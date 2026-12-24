#include <bpf/bpf_helpers.h>

/*
summary:
*/
SEC("cgroup/connect4")
int block_connect4(){
    return 0;
}

char LICENSE[] SEC("license") = "GPL";