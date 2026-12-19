//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#define AF_INET 2
#define AF_INET6 10
#define DIR_OUTBOUND 1
#define DIR_INBOUND 2

#define EVENT_CONNECT  1
#define EVENT_CONNECT_FAIL 2
#define EVENT_ACCEPT 3
#define EVENT_CLOSE 4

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
    __u8 type;             // type of event
    __u8 direction;
    __u8 oldstate;
    __u8 newstate;
    __u8 pad[2];
    __u8 saddr[16];        // source address
    __u8 daddr[16];        // destination address
    char comm[16];         // command used to start the connection
};

const struct event *unused __attribute__((unused));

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
this function basically prepares the event struct and stores it in events map
which we pass then to user space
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

    /*
    here we are using function because if adderess is wrong then there can kernel fualt
    function will handle that
    */
    if(ctx->family == AF_INET){
        bpf_probe_read_kernel(e->saddr, 4, ctx->saddr);
        bpf_probe_read_kernel(e->daddr, 4, ctx->daddr);
    }
    else{
        bpf_probe_read_kernel(e->saddr, 16, ctx->saddr_v6);
        bpf_probe_read_kernel(e->daddr, 16, ctx->daddr_v6);
    }

    if(type == EVENT_CLOSE){
        // tcp_sock struct object stores value of how much bytes of data received and 
        // transmitted
        struct tcp_sock *tp = (struct tcp_sock *)(long)ctx->skaddr;
        e->rx_bytes = BPF_CORE_READ(tp, bytes_received);
        e->tx_bytes = BPF_CORE_READ(tp, bytes_acked);
    }

    bpf_ringbuf_submit(e,0);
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

    // each TCP connection has crossponding tcp_sock struct, via which we store info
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
            emit(
                ctx, c, c->direction == DIR_OUTBOUND ? EVENT_CONNECT : EVENT_ACCEPT,
                now - c->start_ns, 0 
            );
            break;
        }

        case TCP_CLOSE: {
            c = bpf_map_lookup_elem(&conns, &sk);
            if(!c){
                return 0;
            }
            if(oldstate == TCP_SYN_SENT){
                emit(ctx, c, EVENT_CONNECT_FAIL, now - c->start_ns, 0);
            }
            else{
                emit(ctx, c, EVENT_CLOSE, 0, now - c->est_ns);
            }
            bpf_map_delete_elem(&conns, &sk);
            break;
        }
    }

    return 0;
}

char LICENSE[] SEC("license") = "GPL";