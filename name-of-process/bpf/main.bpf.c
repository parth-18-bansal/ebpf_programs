#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

/*
this ebpf program will run if execve syscall is called

here we are not using vmlinux.h, it is useful when we have to read the kernel structures. 
vmlinux.h contains the definitions of every type in kernel. In this program we reading any 
data type of kernel.
*/
SEC("tracepoint/syscalls/sys_enter_execve")
int handle_execve(void *ctx){
    char comm[16];

    // this function gets the name of the process that is currently executing on the cpu
    bpf_get_current_comm(&comm, sizeof(comm));

    // this function prints debugging messages from ebpf programs into kernel tracing output
    bpf_printk("execve called by %s\n", comm);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";