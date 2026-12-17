//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

SEC("tracepoint/sock/inet_sock_set_state")
int handel_set_state(){
    
}