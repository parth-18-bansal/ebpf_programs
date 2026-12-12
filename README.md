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
sudo apt install golang-go clang llvm libbpf-dev linux-tools-common linux-tools-$(uname -r) bpftool

```

**Explanation**
1. `golang` - we need go to compile our go loader and go binary that we will create
2. we have linux ebpf VM, that verify and execute the ebpf program, this eBPF VM does not understands
   x86 instructions, it needs eBPF bytecode. so we have to convert C source code into eBPF bytecode.
2. `clang`  - it checks c syntax and types, parse c source code into LLVM IR(intermediate              representation ). It is common representation that various backends can understand
3. `llvm`   - it optimised this LLVM IR, and uses its **BPF backend** to generate eBPF bytecode. After that **LLVM's object file machinery** packages them into .o file(ELF object file), it contains ebpf bytecode instruction + metadata.
4. `libbpf-dev` - .c file we are using bpf/bpf_helpers.h, this package provide this header. So it is build time dependency from C side.
5. `linux-tools-common` - it provide common linux performance tools like perf, it is general tool
it is not specifically related to ebpf
6. `linux-tools` - these are useful for debugging ebpf
7. `bpftools` - by this we can inspect what is happening inside the kernel. 

## For running the program:
```bash
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
go mod init hello-ebpf
go get github.com/cilium/ebpf
```
**Explanation**
1. These are one-time steps(per project)
2. `btf dump` - /sys/kernel/btf/vmlinux is a special file that kernel exposes, it contains BTF(BPF type format) data, a compact binary description of every type in our running kernel for e.g. every struct, types, enums, typedefs etc.
So here we are reading BTF data and translating it into C declarations and storing the output into 
vmlinux.h so we need command only if we are using vmlinux.h in ebpf program.
3. `go mod init` - initialise the go module. it creates the go.mod and go.sum
4. `go get` - it download the cilium/ebpf, go get is use to install the dependencies. source code of download modules get cache at `go/pkg/mod/cache`. it also update the go.mod


```bash
go install github.com/cilium/ebpf/cmd/bpf2go@latest
export PATH=$PATH:$(go env GOPATH)/bin
```

**Permanent set of path**
1. vim ~/.bashrc
2. add this line at the end of file: export PATH=$PATH:$(go env GOPATH)/bin
3. source ~/.bashrc
4. by this we can directly access the bpf2go

**Explanation**
1. installing the bpf2go cli tool and setting the path, by setting in path we can directly access the 
bpg2go from shell.
2. `go install` - it is used to install the executable go tools, it download the source code,
then compile it and the store the executable at go/bin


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
                    After this go application(Loader), can read the ebpf bytecode from generated
                    go files and load them into kernel using cilium/ebpf.
                  - in this command arguments are like this:
                    a. main - go package underwhich generated files will come in
                    b. hello - prefix that will be used in nameing the generated go files and o files
                    c. hello.c - name of the c file that we will use
2. `go build`     - go compiler packs the embedded bytecode into the binary. so basically i have two go files, main.go(loader) and main_bpfeb.go(generated go files which embeds ebpf bytecode). this command creats a executable binary by combining them and compiling them. and we can directly run that binary.
name of the binary will be hello.
3. `sudo ./hello` - This actually loads and runs the eBPF program, when we run this executable binary, it will loaded the embed ebpf bytecode into the kernel and attach it to the specified tracepoint.


**Flow**
1. main.go(loader file) + program.c(ebpf program)
2. program_bpfel.o (ELF object file) - it contains the ebpf bytecode + metadata, generated by clang + llvm via bpf2go
3. program_bpfel.go - it is generated by the bpf2go, ebpf bytecode is embeded in it
4. ebpf-loader - it is complete binary that contains the loader + generated go files, we can directly run it.


**Running**

```bash
sudo cat /sys/kernel/tracing/trace_pipe
```

1. run this in second terminal to see the output