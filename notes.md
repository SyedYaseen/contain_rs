# Extract alpine fs to location: 
mkdir /tmp/cont_fs
tar -xf ./alpine-rootfs.tar -C /tmp/cont_fs


cargo run -- --rootfs /tmp/cont_fs --memory 256 --cpu 20 --hostname 'test1' --pids 32 -- '/bin/sh' 'cat' '/proc/self/status'

cargo-watch -x "run -- --rootfs /tmp/cont_fs --memory 256 --cpu 20 --hostname 'test1' --pids 32 -- '/bin/sh' 'ls'"

# Err handling:
Links: 
https://oida.dev/rust-error-handling/
https://oida.dev/rust-enums-wrapping-errors/

# Capabilties
- Absolute Limit: It defines the maximum capabilities a process can ever have in its permitted set, even if it runs a file with root privileges (setuid).
 - A process can drop capabilities from its bounding set, but it can never add them back.
 - Child Inheritance: Once a capability is removed from the bounding set, no future child processes spawned by that application can ever regain it.


## Capability Sets
- Effective: The active list of permissions the task uses right now for security checks.
- Permitted: The maximum pool of rights the task is allowed to hold and move into the effective set.
- Inheritable: The rights that can pass down from a parent program to a new child program when it starts.
- Bounding set: The bounding set is a kernel-enforced ceiling that restricts the privileges a process can ever acquire, acting as a blind system-wide limit for safety.


## How to?
- capset -> for effective, permitted, inhertaible caps
- prcctl -> bounding set