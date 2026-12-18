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

struct event {
    __u64 ts_ns;           // timestamp of event in nanosecond
    __u64 latency_ns;      // time taken for SYN ----> ESTABLISHMENT or SYN ----> FAILURE 
    __u64 duration_ns;     // time taken for ESTABLISHMENT ---> CLOSE
    __u64 rx_bytes;        // number of bytes recieved via connection
    __u64 tx_bytes;        // number of bytes transmitted via connection
    __u32 pid;
    __u16 sport;           // source port;
    __u16 dport;           // destination port;
    __u16 family;          //ipv4 or ipv6
    __u8 type;             // socket type
    __u8 direction;
    __u8 oldstate;
    __u8 newstate;
    __u8 pad[2];
    __u8 saddr[16];        // source address
    __u8 daddr[16];        // destination address
    char comm[16];         // command used to start the connection
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, struct conn);
} conns SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24); //16MiB
} events SEC(".maps");

/*
*/
static __always_inline void emit(
    struct trace_event_raw_inet_sock_set_state *ctx,
    struct conn *c,
    __u8 type,
    __u64 latency,
    __u64 duration
){
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

    if(!e){
        return; // ring buffer is full
    }

    // memset is used to fill the memory space with a value from AIOS
    __builtin_memset(e, 0, sizeof(*e)); 

    e->ts_ns    = bpf_ktime_get_ns();
    e->latency_ns = latency;
    e->duration_ns = duration;
    e->type        = type;
    e->direction  = c->direction;
    e->pid        = c->pid;
    
    // comm is stored in array so we have to use the memcpy from AIOS
    __builtin_memcpy(e->comm, c->comm, sizeof(e->comm));

    e->oldstate  = ctx->oldstate;
    e->newstate  = ctx->newstate;
    e->family    = ctx->family;
    e->sport     = ctx->sport;
    e->dport     = ctx->dport;

    
}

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
            if(!c){
                return 0; // handshake started before the tracer attached
            }
            c->est_ns = now;
            break;
        }

        case TCP_CLOSE: {
            c = bpf_map_lookup_elem(&conns, &sk);
            if(!c){
                return 0;
            }
            bpf_map_delete_elem(&conns, &sk);
            break;
        }

        return 0;
    }




}