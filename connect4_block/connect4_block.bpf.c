//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <linux/in.h>

#ifndef BLOCKED_IP
#define BLOCKED_IP 0x01010101
#endif

#define VIP 0x01020304 //1.2.3.4
#define VIP_PORT 80

#define BACKEND_IP 0x7f000001 // 127.0.0.1
#define BACKEND_PORT 8080

/*
summary: we can attach this program to a cgroup, then by this all the process that
belong to that cgroup can not established outgoing connection to the blocked_ip

here ctx is the address of the struct so we can change the destination address for redirection 
fuctionality.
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


    we can see the defination of the bpf_sock_addr struct in this file
    /usr/include/linux/bpf.h

    using commands like grep -A50 "struct bpf_sock_addr" /usr/include/linux/bpf.h
    */



    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    __u16 port = bpf_ntohs((__u16)ctx->user_port);

    __u32 ip = bpf_ntohs(ctx->user_port);

    /*
    ********************
    IP Blocking
    ********************
    */
    if(ip == BLOCKED_IP){
        bpf_printk("connect4 blocked: pid=%d port=%d", pid, port);

        return 0; //deny
    }


    /*
    ********************
    Redirection
    ********************
    */

    if(ctx->protocol == IPPROTO_TCP && ip == VIP && port == VIP_PORT){
        ctx->user_port = bpf_htonl(BACKEND_PORT);
        ctx->user_ip4 = bpf_htonl(BACKEND_PORT);

        bpf_printk("connect4 redirected: pid=%d to port=%d", pid, BACKEND_PORT);
    }

    return 1; // allow
}

char LICENSE[] SEC("license") = "GPL";