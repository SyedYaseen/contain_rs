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
    let (child_rx, child_tx) = pipe().unwrap();

    /*
     * Fork:
     * - Creates a copy of current process that calls it. Along with any file descriptors amongst other things,
     * that why the parent_rx (fds) are accessible in both the processes.
     * - Pipes are necessary for inter process comms.
     * - Still in ALL ns of the current process.
     *
     * Unshare:
     * - Separates/ isolates the calling process into a new ns provided the flags are present. It creates a new ns for each flag that is provided.
     * - There are multiple NS, one for each flag.
     * - Most unshare flag move current process into the new ns,
     * - but the CLONE_NEWPID only creates new ns for its children to use, since a process cannot change its PID after creation.
     *
     * OuterFork:
     * - Fork - Get handles to parent and child process.
     * - Wait for the child to be created (signal from pipe) move to its NEWUSER ns.
     * - Use the parent process to write to the uid, gid maps.
     * - This will provide root capability to the non-root (host) user, root capabilities inside the child process thats in a new user ns.
     * - The setgroups also needs to be denied to avoid the user inside the child process from giving it elevated privileges after we create the process
     * - Since all this needs to be done by the parent process running on the host, we are forking it.
     * - Then signal the child to proceed, using the pipe.
     * - Wait for the child to complete, without wait the parent will end instantly and child will be orphaned (running idefintely(?) without any parent)
     * - This requirement of two processes is also why an unshare at this level wont work.
     */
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
            /*
             * Unshare with CLONE_NEWUSER to move the process to a new ns.
             * The process is now running as root inside the new ns.
             * But this needs the ui/gid mapping (done in parent). Without that step the files will look like its not owned by nobody(random UID) and its not really root yet.
             * Signal the parent that the child process(from fork) created and is moved to new user ns(unshared).
             */
            unshare(CloneFlags::CLONE_NEWUSER).unwrap();
            unistd::write(child_tx, "1".as_bytes()).unwrap();
            let mut buf: [u8; 1] = [0; 1];
            unistd::read(parent_rx, &mut buf[..]).unwrap();

            /*
             * Wait until the gid/pid maps are done on parent, once done proceed to add other flags that are necessary other new NS for NEWNET, PID etc.
             * The other flags need root privileges, but the privileges need to be granted to a new user
             * So a new user NS is created and the process moves into it, then the gid/uid maps grant privileges.
             * Which is why other flags cant be merged with CLONE_NEWUSER and also why two unshares are necessary, one to create new user ns and other to get other items.
             */
            if String::from_utf8_lossy(&buf).into_owned() == "1" {
                match unshare(flags) {
                    /*
                     * Foking again since the PID clone flag that isolates the actual process into its own NS, is applied only on the child process
                     * Since eventhough other flags might move the current process to its own ns, a PID of a process cannot change once its created.
                     * So the benefits of applying the PID flag are visible only on the new child process, hence forking and creating the actual run command inside.
                     * 
                     * Refning my notes by claude:
                     * Forking again since CLONE_NEWPID only affects children of the calling process,
                     * not the calling process itself — a PID cannot change after a process is created.
                     * The first child spawned after unshare(CLONE_NEWPID) becomes PID 1 in the new namespace.
                     *
                     * PID 1 is significant: if PID 1 exits, the kernel kills all other processes
                     * in that PID namespace. It also needs to reap zombie children (wait() on them)
                     * or they accumulate. In a real container runtime this is why an init process
                     * (tini, dumb-init) is used. Here /bin/sh takes that role.
                     * 
                     */
                    Ok(_) => match unsafe { fork() } {
                        Ok(Parent { child }) => {
                            waitpid(child, None);
                        }
                        Ok(child) => {
                            if String::from_utf8_lossy(&buf).into_owned() == "1" {
                                let new_root = "/home/loop/p/contain_rs/cont_fs/";
                                let old_root = "/home/loop/p/contain_rs/cont_fs/old_root";

                                fs::create_dir_all(old_root).unwrap();

                                // Saw err epecting the new root be created as a mount point for the process to work.
                                let _ = mount::mount(
                                    Some(new_root),
                                    new_root,
                                    None::<&str>,
                                    MsFlags::MS_BIND | MsFlags::MS_REC,
                                    None::<&str>,
                                )
                                .unwrap();

                                /*
                                 * Pivot root is more secure than chroot, since if a process inside the isolated process retains host admin privileges
                                 * it can break out and cause harm to host fs.
                                 *
                                 * Old root (host fs) is atomically mounted by the pivot root when we just provide a folder inside the new_root.
                                 * old_root strictly necessary to be inside new_root (src:man docs), since pivot root is a atomic VFS op - 
                                 * since new_root is the bind mount and the old_root must live inside new_root so the kernel can swap in one step.
                                 */
                                pivot_root(new_root, old_root).unwrap();
                                set_current_dir("/").unwrap();

                                //Proc can be mounted only with root privileges.
                                let _ = mount::mount(
                                    Some("/proc"),
                                    "/proc",
                                    Some("proc"),
                                    MsFlags::empty(),
                                    None::<&str>,
                                )
                                .unwrap();

                                sethostname("mycont").unwrap();

                                // Unmount and remove host root for security
                                mount::umount2("/old_root", mount::MntFlags::MNT_DETACH).unwrap();
                                fs::remove_dir_all("/old_root").unwrap();

                                let path = CString::new("/bin/sh").unwrap();
                                let args = [CString::new("sh").unwrap()];
                                let env = [CString::new("TERM=xterm").unwrap()];

                                // Actual process calling inside isolated container process.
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
