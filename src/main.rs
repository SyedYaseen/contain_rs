use clap::Parser;
use nix::{
    libc::SIGCHLD,
    mount::{self, MntFlags, MsFlags},
    sched::{CloneFlags, clone},
    sys::wait::waitpid,
    unistd::{self, AccessFlags, Pid, access, execve, pipe, pivot_root, sethostname, write},
};
use std::{
    env::{self, set_current_dir},
    ffi::CString,
    fs::{self, read_to_string},
    os::unix::process::CommandExt,
    path::PathBuf,
    process,
    sync::Arc,
};
use uuid::Uuid;

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    #[arg(short, long)]
    rootfs: String,

    #[arg(short, long)]
    memory: u32,

    #[arg(short, long)]
    cpu: u32,

    #[arg(short, long)]
    pids: u16,

    #[arg(short = 'H', long)]
    hostname: String,

    #[arg(trailing_var_arg = true)]
    cmd: Vec<String>,
}
// docker run <img> "/bin/bash"

const _RE_EXEC: &str = "_CONTAINER_RE_EXEC";
const _REL_OLD_ROOT: &str = "old_root";
const _ABS_OLD_ROOT: &str = "/old_root";

fn main() {
    println!("Starting contain_rs");
    let args = Args::parse();

    println!("cmd {:#?}", args);

    // let args: Vec<String> = env::args().skip(1).collect();
    // let cargs: Vec<CString> = args.into_iter().map(|a| CString::new(a).unwrap()).collect();

    let cg_root = ensure_delegated_cgroup();
    let container_id = Uuid::new_v4().to_string();
    run(&args, &cg_root, &container_id);
    cgroup_cleanup(&cg_root, &container_id);
}

fn cgroup_cleanup(cg_root: &PathBuf, container_id: &str) {
    let cg_path = &cg_root.join(container_id);
    let cg_path = cg_path.to_str().unwrap();

    _ = fs::remove_dir(cg_path)
        .inspect_err(|e| eprintln!("Failed to remove cgroup directory: {}", e));
}

fn ensure_delegated_cgroup() -> PathBuf {
    let cg_root = match get_delegated_root() {
        Some(cg_root) => cg_root,
        None => {
            if std::env::var(_RE_EXEC).is_ok() {
                eprintln!("Container already reexec. Failed to get a delegated cgroup path");
                std::process::exit(1)
            }

            let curr_exe = std::env::current_exe().unwrap();
            let err = std::process::Command::new("systemd-run")
                .args(["--user", "--scope", "-p", "Delegate=yes", "--"])
                .arg(&curr_exe)
                .args(std::env::args().skip(1))
                .env(_RE_EXEC, "1")
                .exec(); //returns only if exec failed

            eprintln!("Failed to exec systemd-run: {err}");
            process::exit(1);
        }
    };
    cg_root
}

fn get_delegated_root() -> Option<PathBuf> {
    let cgroup_loc = read_to_string("/proc/self/cgroup").unwrap();
    let relative = cgroup_loc
        .lines()
        .find(|l| l.starts_with("0::"))
        .unwrap()
        .trim_start_matches("0::");

    let full = PathBuf::from("/sys/fs/cgroup").join(relative.trim_start_matches("/"));

    full.ancestors()
        .filter(|p| p.starts_with("/sys/fs/cgroup/user.slice"))
        .filter(|p| access(p.iter().as_path(), AccessFlags::W_OK).is_ok())
        .last()
        .map(|p| p.to_path_buf())
}

fn run(args: &Args, cg_root: &PathBuf, container_id: &str) {
    let new_root = PathBuf::from(&args.rootfs);
    let old_root = new_root.join(_REL_OLD_ROOT);

    let flags = CloneFlags::CLONE_NEWNS
        | CloneFlags::CLONE_NEWNET
        | CloneFlags::CLONE_NEWPID
        | CloneFlags::CLONE_NEWUTS
        | CloneFlags::CLONE_NEWUSER
        | CloneFlags::CLONE_NEWCGROUP;

    let (parent_rx, parent_tx) = pipe().unwrap();
    let (child_rx, child_tx) = pipe().unwrap();
    let parent_rx_ptr = Arc::new(parent_rx);
    let child_tx_ptr = Arc::new(child_tx);
    let mut process_stack: [u8; 1024 * 1024] = [0; 1024 * 1024];

    let cb = Box::new(move || {
        let tx = child_tx_ptr.clone();
        write(tx, "1".as_bytes()).unwrap();

        let mut buf: [u8; 1] = [0; 1];
        let rx_clone = parent_rx_ptr.clone();
        unistd::read(rx_clone, &mut buf).unwrap();
        if buf == "1".as_bytes() {
            if let Err(e) = fs::create_dir_all(&old_root) {
                eprintln!("Failed to create {:?} dir. Err: {:#?}", old_root, e);
                return 1;
            }

            /*
             Before mount propagation is made private:

             452 420 0:63 / / rw,relatime master:343 - tmpfs tmpfs rw,inode64,huge=within_size
             453 452 0:64 / /proc rw,relatime - proc /proc rw

             We see "master:343", which means this mount is part of a shared
             mount peer group. Mount events (mount/unmount operations) can
             propagate between this namespace and other namespaces sharing this
             mount.

             After:

             452 420 0:63 / / rw,relatime - tmpfs tmpfs rw,inode64,huge=within_size
             453 452 0:64 / /proc rw,relatime - proc /proc rw

             "master:343" disappeared, meaning this mount is now private.

             The container namespace no longer shares mount propagation with the host.
             Mounts created inside the container do not leak to the host, and host
             mount changes do not appear inside the container.

             MS_REC is used so the private setting applies recursively to mounts
             underneath the root mount.
            */
            if let Err(e) = mount::mount(
                None::<&str>,
                "/",
                None::<&str>,
                MsFlags::MS_PRIVATE | MsFlags::MS_REC,
                None::<&str>,
            ) {
                eprintln!("Failed to mount '/'. Err: {:#?}", e);
                return 1;
            }

            if let Err(e) = mount::mount(
                Some(&new_root),
                &new_root,
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                None::<&str>,
            ) {
                eprintln!("Failed to mount '/'. Err: {:#?}", e);
                return 1;
            }

            if let Err(e) = pivot_root(&new_root, &old_root) {
                eprintln!("Failed to pivot root. Err: {:#?}", e);
                return 1;
            }

            set_current_dir("/").unwrap();

            if let Err(e) = mount::mount(
                Some("/proc"),
                "/proc",
                Some("proc"),
                MsFlags::empty(),
                None::<&str>,
            ) {
                eprintln!("Failed to mount '/proc'. Err: {:#?}", e);
                return 1;
            }

            sethostname(&args.hostname).unwrap();

            mount::umount2(_ABS_OLD_ROOT, MntFlags::MNT_DETACH).unwrap();

            fs::remove_dir_all(_ABS_OLD_ROOT).unwrap();

            let env = [CString::new("TERM=xterm").unwrap()];

            let cmd_: Vec<CString> = args
                .cmd
                .iter()
                .map(|a| CString::new(a.as_str()).unwrap())
                .collect();

            let Err(e) = execve(&cmd_[0], &cmd_[1..], &env);

            eprintln!("execve failed {}", e);
            return 0;
        }
        0
    });

    let pid = unsafe { clone(cb, &mut process_stack, flags, Some(SIGCHLD as i32)).unwrap() };
    println!(" === Cloned pid: {}", pid);

    let mut buf: [u8; 1] = [0; 1];
    unistd::read(child_rx, &mut buf).unwrap();

    if buf == "1".as_bytes() {
        let uid_ = format!("/proc/{}/uid_map", pid);
        let gid_ = format!("/proc/{}/gid_map", pid);
        let gid_lock = format!("/proc/{}/setgroups", pid);

        fs::write(&uid_, format!("0 {} 1", unistd::getuid())).unwrap();
        fs::write(gid_lock, "deny").unwrap();
        fs::write(&gid_, format!("0 {} 1", unistd::getgid())).unwrap();

        //Cgroup setup
        setup_cgroup(pid, cg_root, container_id, args);

        write(parent_tx, "1".as_bytes()).unwrap();
        waitpid(pid, None).unwrap();
    }
}

fn setup_cgroup(pid: Pid, cg_root: &PathBuf, container_id: &str, args: &Args) {
    let cg_path = &cg_root.join(container_id);
    let cg_path = cg_path.to_str().unwrap();

    fs::create_dir_all(&cg_path).unwrap();
    fs::write(
        format!("{}/memory.max", cg_path),
        (args.memory * 1024 * 1024).to_string(),
    )
    .unwrap();
    let cpu_period_us: u32 = 100_000;
    let cpu_quota_us = cpu_period_us * args.cpu / 100;
    fs::write(
        format!("{}/cpu.max", cg_path),
        format!("{} {}", cpu_quota_us, cpu_period_us),
    )
    .unwrap();
    fs::write(format!("{}/pids.max", cg_path), args.pids.to_string()).unwrap();
    fs::write(format!("{}/cgroup.procs", cg_path), pid.to_string()).unwrap();
}
