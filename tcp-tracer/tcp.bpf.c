//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#define AF_INET 2
#define AF_INET6 10
#define DIR_OUTBOUND 1
#define DIR_INBOUND 2

// connection struct
struct conn {
    __u64 start_ns; // time when SYN_SENT(outgoing connection) / SYN_RECV(incoming connection) seen
    __u64 est_ns;   // time when established was seen(if it is 0 then it means connection establised failure)
    
    __u32 pid;

    __u8 direction; // direction of the connection outgoing or incoming
    __u8 pad[3]; // to make size of complete struct 40 bytes
    char comm[16];

};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, struct conn);
} conns SEC(".maps");

/*
this ebpf program will run whenever there is change in the states of the tcp socket
like closed. syn_sent, establised etc

here kernel give the details about the event via struct trace_event_raw_inet_sock_set_state
we can see what info kernel will give by see the content of this file: /sys/kernel/tracing/events/sock/inet_sock_set_state


*/
SEC("tracepoint/sock/inet_sock_set_state")
int handel_set_state(struct trace_event_raw_inet_sock_set_state *ctx){
    // checking if protocol is tcp or not
    if(ctx->protocol != IPPROTO_TCP){
        return 0;
    }

    if(ctx->family != AF_INET && ctx->family != AF_INET6){
        return 0;
    }

    // each connection has crossponding sock struct, via which we store info
    // about the connection. skaddr is the address of that sock struct's object
    __u64 sk = (__u64)ctx->skaddr;

    // get current timein in nano second
    __u64 now = bpf_ktime_get_ns();

    // old state of the socket
    int oldstate = ctx->oldstate;

    struct conn *c;

    switch(ctx->newstate){
        case TCP_SYN_SENT: {
            // it means current task is the caller, we started the connection
            struct conn nc = {};
            nc.start_ns = now;
            nc.direction = DIR_OUTBOUND;
            nc.pid = bpf_get_current_pid_tgid() >> 32;
            bpf_get_current_comm(&nc.comm, sizeof(nc.comm));
            bpf_map_update_elem(&conns, &sk, &nc, BPF_ANY);
            break;
        }

        case TCP_SYN_RECV: {
            struct conn nc = {};
            nc.start_ns = now;
            nc.direction = DIR_INBOUND;
            bpf_map_update_elem(&conns, &sk, &nc, BPF_ANY);
            break;
        }

        case TCP_ESTABLISHED: {
            c = bpf_map_lookup_elem(&conns, &sk);
        }
    }




}