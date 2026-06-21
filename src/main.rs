use std::{
    env::{self, set_current_dir},
    ffi::CString,
    fs::{self, read_to_string},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process,
    sync::Arc,
};

use cgroups_rs::{
    CgroupPid,
    fs::{cgroup, cgroup_builder, hierarchies},
};
use nix::{
    fcntl::{OFlag, open},
    libc::SIGCHLD,
    mount::{self, MntFlags, MsFlags},
    sched::{CloneFlags, clone},
    sys::{signal::Signal::SIGTERM, stat::Mode, wait::waitpid},
    unistd::{
        self, AccessFlags, Pid, access, close, execve, fchdir, pipe, pivot_root, sethostname, write,
    },
};

// docker run <img> "/bin/bash"

const _RE_EXEC: &str = "_CONTAINER_RE_EXEC";
fn main() {
    println!("Starting contain_rs");
    let args: Vec<String> = env::args().collect();
    let cargs: Vec<CString> = args.into_iter().map(|a| CString::new(a).unwrap()).collect();

    let cg_root = ensure_delegated_cgroup();
    run(&cargs[1..], cg_root);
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

fn run(args: &[CString], cg_root: PathBuf) {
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
            println!(
                "Current uid: {} | gid: {}",
                unistd::getuid(),
                unistd::getgid()
            );

            let new_root = "/tmp/cont_fs/";
            let old_root = "/tmp/cont_fs/old_root";
            fs::create_dir_all(old_root).unwrap();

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
            mount::mount(
                None::<&str>,
                "/",
                None::<&str>,
                MsFlags::MS_PRIVATE | MsFlags::MS_REC,
                None::<&str>,
            )
            .unwrap();

            mount::mount(
                Some(new_root),
                new_root,
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                None::<&str>,
            )
            .unwrap();

            pivot_root(new_root, old_root).unwrap();
            set_current_dir("/").unwrap();

            mount::mount(
                Some("/proc"),
                "/proc",
                Some("proc"),
                MsFlags::empty(),
                None::<&str>,
            )
            .unwrap();

            sethostname("cloneCont").unwrap();

            mount::umount2("/old_root", MntFlags::MNT_DETACH).unwrap();

            fs::remove_dir_all("/old_root").unwrap();

            let path = CString::new("/bin/sh").unwrap();
            let args = [CString::new("sh").unwrap()];
            let env = [CString::new("TERM=xterm").unwrap()];

            execve(&path, &args, &env).unwrap();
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
        setup_cgroup(pid, cg_root);

        write(parent_tx, "1".as_bytes()).unwrap();
        waitpid(pid, None).unwrap();
    }
}

fn setup_cgroup(pid: Pid, cg_root: PathBuf) {
    let cg_path = &cg_root.join("my_cont");
    let cg_path = cg_path.to_str().unwrap();

    fs::create_dir_all(&cg_path).unwrap();
    fs::write(format!("{}/memory.max", cg_path), "536870912").unwrap();
    fs::write(format!("{}/cpu.max", cg_path), "50000 1000000").unwrap();
    fs::write(format!("{}/pids.max", cg_path), "32").unwrap();
    fs::write(format!("{}/cgroup.procs", cg_path), pid.to_string()).unwrap();
}
