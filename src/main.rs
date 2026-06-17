use std::{
    env::{self, set_current_dir},
    ffi::CString,
    fs,
    sync::Arc,
};

use nix::{
    libc::SIGCHLD,
    mount::{self, MntFlags, MsFlags},
    sched::{CloneFlags, clone},
    sys::{signal::Signal::SIGTERM, wait::waitpid},
    unistd::{self, close, execve, pipe, pivot_root, sethostname, write},
};

// docker run <img> "/bin/bash"

fn main() {
    println!("Starting contain_rs");
    let args: Vec<String> = env::args().collect();
    let cargs: Vec<CString> = args.into_iter().map(|a| CString::new(a).unwrap()).collect();
    run(&cargs[1..]);
}

fn run(args: &[CString]) {
    let flags = CloneFlags::CLONE_NEWNS
        | CloneFlags::CLONE_NEWNET
        | CloneFlags::CLONE_NEWPID
        | CloneFlags::CLONE_NEWUTS
        | CloneFlags::CLONE_NEWUSER;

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

            let new_root = "/home/loop/p/contain_rs/cont_fs/";
            let old_root = "/home/loop/p/contain_rs/cont_fs/old_root";
            fs::create_dir_all(old_root).unwrap();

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

    let mut buf: [u8; 1] = [0; 1];
    unistd::read(child_rx, &mut buf).unwrap();

    if buf == "1".as_bytes() {
        let uid_ = format!("/proc/{}/uid_map", pid);
        let gid_ = format!("/proc/{}/gid_map", pid);
        let gid_lock = format!("/proc/{}/setgroups", pid);

        fs::write(&uid_, format!("0 {} 1", unistd::getuid())).unwrap();
        fs::write(gid_lock, "deny").unwrap();
        fs::write(&gid_, format!("0 {} 1", unistd::getgid())).unwrap();

        write(parent_tx, "1".as_bytes()).unwrap();
        waitpid(pid, None).unwrap();
    }
}
