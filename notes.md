How to get the container fs along with important files. fs of the "image"

1. Create temp container
docker create --name extraction-target alpine:latest

2. Export the container's entire internal filesystem layout into a tarball
docker export extraction-target > alpine-rootfs.tar

3. Clean up the container
docker rm extraction-target

4. Extract it into your project's directory
mkdir -p ./cont-fs
tar -xf alpine-rootfs.tar -C ./cont-fs