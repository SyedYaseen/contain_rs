use capctl::{
    Cap::{
        self, AUDIT_WRITE, CHOWN, DAC_OVERRIDE, FOWNER, FSETID, KILL, MKNOD, NET_BIND_SERVICE,
        NET_RAW, SETFCAP, SETGID, SETPCAP, SETUID, SYS_CHROOT,
    },
    CapState, ambient, bounding,
};
use clap::Parser;
use nix::{
    libc::SIGCHLD,
    mount::{self, MntFlags, MsFlags},
    sched::{CloneFlags, clone},
    sys::wait::waitpid,
    unistd::{self, AccessFlags, Pid, access, execve, pipe, pivot_root, sethostname, write},
};
use std::{
    env::set_current_dir,
    ffi::CString,
    fs::{self, read_to_string},
    iter,
    os::{linux::raw::stat, unix::process::CommandExt},
    path::PathBuf,
    process,
    sync::Arc,
};
use uuid::Uuid;

use crate::err::AppErr::{self, CustomErr};
mod err;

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
const _KEEP_CAPS: [Cap; 14] = [
    CHOWN,
    DAC_OVERRIDE,
    FOWNER,
    FSETID,
    KILL,
    SETGID,
    SETUID,
    NET_BIND_SERVICE,
    NET_RAW,
    SYS_CHROOT,
    MKNOD,
    AUDIT_WRITE,
    SETFCAP,
    SETPCAP,
];

fn main() {
    println!("Starting contain_rs");
    let args = Args::parse();

    let Ok(cg_root) = ensure_delegated_cgroup() else {
        process::exit(1)
    };

    let container_id = Uuid::new_v4().to_string();
    _ = run(&args, &cg_root, &container_id);
    _ = cgroup_cleanup(&cg_root, &container_id);
}

fn cgroup_cleanup(cg_root: &PathBuf, container_id: &str) -> Result<(), AppErr> {
    let cg_path = &cg_root.join(container_id);

    fs::remove_dir(cg_path)
        .inspect_err(|e| eprintln!("Failed to remove cgroup directory: {}", e))?;

    Ok(())
}

fn ensure_delegated_cgroup() -> Result<PathBuf, AppErr> {
    let cg_root = match get_delegated_root() {
        Some(cg_root) => cg_root,
        None => {
            if std::env::var(_RE_EXEC).is_ok() {
                eprintln!("Container already reexec. Failed to get a delegated cgroup path");
                std::process::exit(1)
            }

            let curr_exe = std::env::current_exe()?;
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
    Ok(cg_root)
}

fn get_delegated_root() -> Option<PathBuf> {
    let cgroup_loc = read_to_string("/proc/self/cgroup")
        .inspect_err(|e| eprintln!("Failed to read to cgroup. Err: {}", e))
        .ok()?;

    let relative = cgroup_loc
        .lines()
        .find(|l| l.starts_with("0::"))?
        .trim_start_matches("0::");

    let full = PathBuf::from("/sys/fs/cgroup").join(relative.trim_start_matches("/"));

    full.ancestors()
        .filter(|p| p.starts_with("/sys/fs/cgroup/user.slice"))
        .filter(|p| access(p.iter().as_path(), AccessFlags::W_OK).is_ok())
        .last()
        .map(|p| p.to_path_buf())
}

fn run(args: &Args, cg_root: &PathBuf, container_id: &str) -> Result<(), AppErr> {
    let new_root = PathBuf::from(&args.rootfs);
    let old_root = new_root.join(_REL_OLD_ROOT);

    let flags = CloneFlags::CLONE_NEWNS
        | CloneFlags::CLONE_NEWNET
        | CloneFlags::CLONE_NEWPID
        | CloneFlags::CLONE_NEWUTS
        | CloneFlags::CLONE_NEWUSER
        | CloneFlags::CLONE_NEWCGROUP;

    let (parent_rx, parent_tx) = pipe()?;
    let (child_rx, child_tx) = pipe()?;
    let parent_rx_ptr = Arc::new(parent_rx);
    let child_tx_ptr = Arc::new(child_tx);
    let mut process_stack: [u8; 1024 * 1024] = [0; 1024 * 1024];

    let cb = Box::new(move || {
        let tx = child_tx_ptr.clone();
        if let Err(e) = write(tx, "1".as_bytes()) {
            eprintln!("Failed to write to pipe. Err: {:#?}", e);
            return 1;
        }

        let mut buf: [u8; 1] = [0; 1];
        let rx_clone = parent_rx_ptr.clone();
        if let Err(e) = unistd::read(rx_clone, &mut buf) {
            eprintln!("Failed to read pipe. Err: {:#?}", e);
            return 1;
        }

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

            if let Err(e) = set_current_dir("/") {
                eprintln!("Failed to set curr dir. Err: {:#?}", e);
                return 1;
            }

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

            if let Err(e) = sethostname(&args.hostname) {
                eprintln!("Failed to set hostname. Err: {:#?}", e);
                return 1;
            }

            if let Err(e) = mount::umount2(_ABS_OLD_ROOT, MntFlags::MNT_DETACH) {
                eprintln!("Failed to umount {}. Err: {:#?}", _ABS_OLD_ROOT, e);
                return 1;
            };

            if let Err(e) = fs::remove_dir_all(_ABS_OLD_ROOT) {
                eprintln!("Failed to remove {}. Err: {:#?}", _ABS_OLD_ROOT, e);
                return 1;
            }

            for cap in Cap::iter() {
                if !_KEEP_CAPS.contains(&cap) {
                    if let Err(e) = bounding::drop(cap) {
                        eprintln!("Failed to remove CAP: {}. Err: {}", cap, e);
                        return 1;
                    }
                }
            }

            /* Capabilities
            -------------------------------------------------------------------
            At this point the bounding set has already been shrunk to _KEEP_CAPS.
            The thread still holds full permitted/effective/inheritable sets
            (inherited from CLONE_NEWUSER), so we now narrow those down to match
            the same keep-list before handing off to the container's command.

            * Before:
            CapInh:	0000000000000000
            CapPrm:	00000000a80425fb
            CapEff:	00000000a80425fb
            CapBnd:	00000000a80425fb
            CapAmb:	0000000000000000

            * After:
            CapInh:	00000000a80425fb
            CapPrm:	00000000a80425fb
            CapEff:	00000000a80425fb
            CapBnd:	00000000a80425fb
            CapAmb:	00000000a80425fb

            Build the target permitted/effective/inheritable state in userspace
            first. This doesn't touch the kernel yet — it's just a local struct.
            */
            let mut state = CapState::empty();
            for &cap in _KEEP_CAPS.iter() {
                state.permitted.add(cap);
                state.inheritable.add(cap);
                state.effective.add(cap);
            }

            /* Commit permitted/effective/inheritable to the kernel in one syscall.
            This MUST happen before the ambient::raise() loop below — ambient
            raise checks the thread's *live* inheritable set, not this struct,
            so inheritable has to already be in place or every raise() will
            fail with EPERM. */

            if let Err(e) = state.set_current() {
                eprintln!("Failed to set capabilties. Err: {}", e);
                return 1; // NOTE: this was falling through before — a failed
                // set_current() left inheritable unset, which is exactly
                // what caused the ambient raises to fail with EPERM.
            }

            /* Ambient capabilities are what let a non-root exec'd process retain
            these capabilities across execve() without needing file capabilities
            set on the binary. Each cap here must already be in both permitted
            and inheritable (just committed above) */
            for &cap in _KEEP_CAPS.iter() {
                if let Err(e) = ambient::raise(cap) {
                    eprintln!("Failed to set cap: {} in Ambient. Err: {}", cap, e);
                    return 1;
                }
            }

            /* no_new_privs is unrelated to capabilities but belongs in this same
            privilege-drop sequence: it stops the exec'd process from regaining
            privilege via a setuid/setgid binary or file capabilities inside
            the container. */
            
            if let Err(e) = capctl::prctl::set_no_new_privs() {
                eprintln!("Failed to block prvileges from being set. Err: {}", e);
                return 1;
            }

            let Ok(xterm_cstr) = CString::new("TERM=xterm") else {
                eprintln!("Failed to build TERM env var.");
                return 1;
            };

            let env = [xterm_cstr];

            let Ok(cmd_): Result<Vec<CString>, _> =
                args.cmd.iter().map(|a| CString::new(a.as_str())).collect()
            else {
                eprintln!("Failed to convert cmd args to cstr");
                return 1;
            };

            let Err(e) = execve(&cmd_[0], &cmd_[1..], &env);

            eprintln!("execve failed {}", e);
            return 0;
        }
        0
    });

    let pid = unsafe { clone(cb, &mut process_stack, flags, Some(SIGCHLD as i32))? };
    println!(" === Cloned pid: {}", pid);

    let mut buf: [u8; 1] = [0; 1];
    unistd::read(child_rx, &mut buf)?;

    if buf == "1".as_bytes() {
        let uid_ = format!("/proc/{}/uid_map", pid);
        let gid_ = format!("/proc/{}/gid_map", pid);
        let gid_lock = format!("/proc/{}/setgroups", pid);

        fs::write(&uid_, format!("0 {} 1", unistd::getuid()))?;
        fs::write(gid_lock, "deny")?;
        fs::write(&gid_, format!("0 {} 1", unistd::getgid()))?;

        //Cgroup setup
        setup_cgroup(pid, cg_root, container_id, args)?;

        write(parent_tx, "1".as_bytes())?;
        waitpid(pid, None)?;
    }
    Ok(())
}

fn setup_cgroup(
    pid: Pid,
    cg_root: &PathBuf,
    container_id: &str,
    args: &Args,
) -> Result<(), AppErr> {
    let cg_path = &cg_root.join(container_id);
    let cg_path = cg_path
        .to_str()
        .ok_or_else(|| CustomErr("Failed to convert str".to_owned()))?;

    fs::create_dir_all(&cg_path)?;
    fs::write(
        format!("{}/memory.max", cg_path),
        (args.memory * 1024 * 1024).to_string(),
    )?;
    let cpu_period_us: u32 = 100_000;
    let cpu_quota_us = cpu_period_us * args.cpu / 100;
    fs::write(
        format!("{}/cpu.max", cg_path),
        format!("{} {}", cpu_quota_us, cpu_period_us),
    )?;
    fs::write(format!("{}/pids.max", cg_path), args.pids.to_string())?;
    fs::write(format!("{}/cgroup.procs", cg_path), pid.to_string())?;
    Ok(())
}
