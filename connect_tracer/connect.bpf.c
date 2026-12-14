//go: build ignore

#include<bpf/bpf_helpers.h>
#include "vmlinux.h"

/*
for ebpf map we are using ring buffer

ring buffer are useful, when we want to reuse the same space
it have two pointer: write pointer and read pointer, write pointer tells where to insert the new data
and read pointer tell up to here consumer has consumed the data, so this space can be reuse
*/
struct{
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_connect")
int handle_connect(){
    __u16 family = 0;
}