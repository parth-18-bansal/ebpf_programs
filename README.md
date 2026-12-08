# ebpf_programs

## install required tools:
# Update apt first
sudo apt update

# Install Go
sudo apt install golang-go

# Install clang and llvm (to compile eBPF C code)
sudo apt install clang llvm

# Install libbpf development files
sudo apt install libbpf-dev

# Install linux headers (needed for vmlinux.h)
sudo apt install linux-headers-$(uname -r)

# Install bpftool (to generate vmlinux.h and Go bindings)
sudo apt install linux-tools-$(uname -r)


# generate the vmlinux.h
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

# compile the c program to the elf object file
clang -O2 -target bpf -c hello.c -o hello.bpf.o
#          ^^^^^^^^^^
#          compile for BPF architecture, not your CPU

# Install bpf2go tool
go install github.com/cilium/ebpf/cmd/bpf2go@latest

# Generate Go bindings from your .bpf.o file
bpf2go -go-package main hello hello.c

# setup go module
go mod init hello-ebpf

# Install cilium ebpf dependency
go get github.com/cilium/ebpf


sudo go run .




**************************************
## Installations
```bash
sudo apt update
sudo apt install golang-go clang llvm
```

**Explanation**
1. `golang` - we need go to compile our go loader and go binary that we will create
2. we have linux ebpf VM, that verify and execute the ebpf program, this eBPF VM does not understands
   x86 instructions, it needs eBPF bytecode. so we have to convert C source code into eBPF bytecode.
2. `clang`  - 
3. `llvm`   - 



## For running the program:
```bash
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
go mod init hello-ebpf
go get github.com/cilium/ebpf
```
**Explanation**
1. These are one-time steps(per project)


```bash
bpf2go -go-package main hello hello.c
go build -o hello
sudo ./hello
```
**Explanation**
1. `bpf2go`       - it calls clang(which use llvm) to compile hello.c into eBPF bytecode and produces
                    hello_bpfel.o and hello_bpfeb.o
                  - it calls llvm-strip to remove the unneeded debug data from these files
                  - it generates go source files, hello_bpfel.go and hello_bpfeb.go
                  - these go files embed the .o bytes using //go:embed and define helper code
                    such as loadHelloObjects() etc.
2. `go build`     - go compiler packs the embedded bytecode into the binary
3. `sudo ./hello` - This actually loads and runs the eBPF program
