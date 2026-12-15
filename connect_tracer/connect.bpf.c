//go: build ignore

#include<bpf/bpf_helpers.h>
#include "vmlinux.h"

#define AF_INET 2
#define AF_INET6 10

// these are the infos that we are collecting
struct event{
    __u32 pid; // process id
    __u32 uid; // user id
    __u16 family; // socket kind
    __u16 port; // destination port 
    __u32 addr4; // destination port number
    __u8  addr6[16];
    char  comm[16]; // which process is initiating the network connection like curl, ping etc, which 
                    // which process calls connect syscall()
};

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

/*
trace_event_raw_sys_enter = this is a linux kernel structure
when process invoke the system call, then when kernel reaches the sys_enter tracepoint
then kernel prepares event info like syscall-id, arguments etc and it invoke the ebpf program and 
provides a pointer to the event data. and then ebpf program access it via ctx pointer.
*/
SEC("tracepoint/syscalls/sys_enter_connect")
int handle_connect(struct trace_event_raw_sys_enter *ctx){

    // sockaddr is argument in connect() syscall, it contains information about the destination addr
    struct sockaddr *uaddr = (struct sockaddr *)ctx->args[1];
    __u16 family = 0;

    /*
    bpf_probe_read_user reads the data from user space sa_family copy it to 
    ebpf program's memory 'family' variable

    sa family specify kind of socket address like ipv4, ipv6 etc.
    */
    bpf_probe_read_user(&family, sizeof(family), &uaddr->sa_family);

    // AF_INET = ipv4 and af_inet6 = ipv6
    if(family != AF_INET && family != AF_INET6){
        return 0;
    }

    /*
    here we are reserving the space of *e size in the events ring buffer, if there is space
    to reserve then it will give the address of that memory space other wise returns null
    */
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

    if(!e){
        return 0;
    }

    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->uid = (__u32)bpf_get_current_uid_gid();

    e->family = family;

    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    /*
    here first we decided kind of the socket, according to that we are fetching the details
    because each socket kind have different struct.
    */
    if(family == AF_INET){
        // complete copy of the stock_addr struct
        struct sockaddr_in sin ={};
        bpf_probe_read_user(&sin, sizeof(sin), uaddr);
        e->port = bpf_ntohs(sin.sin_port);
        e->addr4 = sin.sin_addr.s_addr;
    }
    else{
        struct sockaddr_in6 sin6 = {};
        bpf_probe_read_user(&sin6, )
    }

}