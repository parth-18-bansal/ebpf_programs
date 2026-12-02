#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("tracepoint/syscalls/sys_enter_execve")
int main(void *ctx){
    char comm[16];
    bpf_get_current_comm(&comm, sizeof(comm));
    bpf_printk("execve called by %s\n", comm);
    return 0;
}

char LICENSE[] SEC("license") = "GPL"