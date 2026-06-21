# How to get the container fs along with important files. fs of the "image"

1. Create temp container
docker create --name extraction-target alpine:latest

2. Export the container's entire internal filesystem layout into a tarball
docker export extraction-target > alpine-rootfs.tar

3. Clean up the container
docker rm extraction-target

4. Extract it into your project's directory
mkdir -p ./cont-fs
tar -xf alpine-rootfs.tar -C ./cont-fs

# What is user delegation?
I need to edit cgroup and to place limits on it.

Context:
- cgroup are a hierarchy of control layers
- There are controllers for mem, cpu, pid limits.

The Problem:
- cgroup changes are done by editing /sys/fs/cgroup/<cg_name>
  - e.g. fs::write(format!("{}/memory.max", cg_path), "536870912").unwrap();
- To edit above we need root access, but we want to run rootless containers.

Solution:
- Use Cgroup v2 user delegation security feature.
- Its handled by systemd and hands over a branch (from hierarchy of cgroups) to a non root user.
- systemd changes ownership of the cgroup folder to non-root so we can edit the cgroup.procs and cgroup.subtree_control


Details:
- Global view from linux perspective on where the cgroups live:
  - Location: /sys/fs/cgroup/user.slice/user-$(id -u).slice/
- When Delegate=yes, this folder access is provided to non-root user to make changes/ add new cgroup
- cat /proc/self/cgroup - is like a link to above but gives the view from a single process' perspective on where its running
- Then write to files for mem, cpu and other limits under the /sys user slice locaiton and move the process inside it - fs::write(format!("{}/cgroup.procs", cg_user_slice_path/my_containerprocess), pid.to_string()).unwrap();

Cmds:
Temp set delegate

Verification:
cgroup:
cd /sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/my_cont

cat cpu.max
50000 1000000

cat memory.max
536870912

cat pids.max
32

Check mounts
cat /proc/self/mountinfo | grep old_root

Check processes
ps aux

