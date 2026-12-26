//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#ifndef BLOCKED_IP
#define BLOCKED_IP 0x01010101
#endif

/*
summary: we can attach this program to a cgroup, then by this all the process that
belong to that cgroup can not established outgoing connection to the blocked_ip
*/
SEC("cgroup/connect4")
int block_connect4(struct bpf_sock_addr *ctx){

    /*
    htonl = host byte order to network byte order long(32 bit)
    in host byte order ip is store in little endian form and in network order number is 
    big endian form. So by hotnl() we convert the ip from little endian to big endian

    cpu in x86 architecture stores ordinary integers in the little endian form  in memory but
    network ports and ip get stored in big endians form that is why we have to convert the blocked_ip
    into big endian.


    here user_port and user_ip4 are in network byte order

    here user_port and user_ip4 are destination port and ip
    */

    if(ctx->user_ip4 != bpf_htonl(BLOCKED_IP)){
        return 1; // allow
    }

    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    __u16 port = bpf_ntohs((__u16)ctx->user_port);

    bpf_printk("connect4 blocked: pid=%d port=%d", pid, port);

    return 0; //deny
}

char LICENSE[] SEC("license") = "GPL";