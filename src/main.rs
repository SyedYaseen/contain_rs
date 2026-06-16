use std::{
    env::{self, set_current_dir},
    ffi::CString,
    fs,
};

use nix::{
    mount::{self, MsFlags},
    sched::{CloneFlags, unshare},
    sys::wait::waitpid,
    unistd::{self, ForkResult::Parent, close, execve, fork, pipe, pivot_root, sethostname, write},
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
        | CloneFlags::CLONE_NEWUTS;

    let (parent_rx, parent_tx) = pipe().unwrap(); // interprocess communication
    let (child_rx, child_tx) = pipe().unwrap(); // interprocess communication

    match unsafe { fork() } {
        Ok(Parent { child }) => {
            close(parent_rx).unwrap();
            println!("2.0 Parent fork before pipe");
            let mut buf: [u8; 1] = [0; 1];
            unistd::read(child_rx, &mut buf[..]).unwrap();
            println!("2. Parent fork reads pipe");

            if String::from_utf8_lossy(&buf).into_owned() == "1" {
                println!("2.1 If case: Parent fork reads pipe and value is 1");
                // pid/ gid config
                let uid_file = format!("/proc/{}/uid_map", child);
                let gid_file = format!("/proc/{}/gid_map", child);
                let gid_lock = format!("/proc/{}/setgroups", child);

                fs::write(&uid_file, format!("0 {} 1", unistd::geteuid()))
                    .expect("Failed to write");

                fs::write(&gid_lock, "deny").unwrap(); // avoid getting/removing groups
                fs::write(&gid_file, format!("0 {} 1", unistd::getgid())).expect("Failed to write");

                write(parent_tx, "1".as_bytes()).unwrap();

                waitpid(child, None).unwrap();
            }
        }
        Ok(child) => {
            close(child_rx).unwrap();
            unshare(CloneFlags::CLONE_NEWUSER).unwrap();
            unistd::write(child_tx, "1".as_bytes()).unwrap();
            let mut buf: [u8; 1] = [0; 1];
            unistd::read(parent_rx, &mut buf[..]).unwrap();

            if String::from_utf8_lossy(&buf).into_owned() == "1" {
                match unshare(flags) {
                    Ok(_) => match unsafe { fork() } {
                        Ok(Parent { child }) => {
                            waitpid(child, None);
                        }
                        Ok(child) => {
                            if String::from_utf8_lossy(&buf).into_owned() == "1" {
                                let new_root = "/home/loop/p/contain_rs/cont_fs/";
                                let old_root = "/home/loop/p/contain_rs/cont_fs/old_root";

                                fs::create_dir_all(old_root).unwrap();

                                let _ = mount::mount(
                                    Some(new_root),
                                    new_root,
                                    None::<&str>,
                                    MsFlags::MS_BIND | MsFlags::MS_REC,
                                    None::<&str>,
                                )
                                .unwrap();

                                pivot_root(new_root, old_root).unwrap();
                                set_current_dir("/").unwrap();

                                let _ = mount::mount(
                                    Some("/proc"),
                                    "/proc",
                                    Some("proc"),
                                    MsFlags::empty(),
                                    None::<&str>,
                                )
                                .unwrap();

                                sethostname("mycont").unwrap();

                                mount::umount2("/old_root", mount::MntFlags::MNT_DETACH).unwrap();
                                fs::remove_dir_all("/old_root").unwrap();

                                let path = CString::new("/bin/sh").unwrap();
                                let args = [CString::new("sh").unwrap()];
                                let env = [CString::new("TERM=xterm").unwrap()];
                                let _ = execve(&path, &args, &env);
                            }
                        }
                        Err(_) => {
                            eprintln!("Failed to inner fork");
                        }
                    },
                    Err(_) => {
                        eprintln!("Failed to unshare");
                    }
                }
            }
        }
        Err(_) => {
            eprintln!("Failed to fork");
        }
    }
}
