//go:build ignore

#include "vmlinux.h"
#include<bpf/bpf_helpers.h>
#include<bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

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
                    // which process calls connect syscall() , command name
};

/*
__attribute tells compiler that we know that unused pointer is not used by anyone other wise
compiler will give warning that there is variable which is not use by anyone.

we are doing this because bpf2go will create go code for those things that are in use so it may
skip event struct while generating go files.
*/
const struct event *unused __attribute__((unused));


/*
for ebpf map we are using ring buffer

ring buffer are useful, when we want to reuse the same space
it have two pointer: write pointer and read pointer, write pointer tells where to insert the new data
and read pointer tell up to here consumer has consumed the data, so this space can be reuse

so flow is like this:
a) sock_addr struct has details about the connection
b) it is in user space
c) first we copy it in ebpf's process memory(present in kernel space)
d) from there copy it into the ebpf map(present in kernel space)
e) from ebpf map any other process in the user space can take it.

ultimately data is going from one user space process to other user space process but in control and 
secure way.v because in user space one process can not access other process's memory
*/
struct{
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

/*
trace_event_raw_sys_enter = this is a linux kernel structure
ebpf program access it via ctx pointer.
this struct lives in kernel memory and ctx points to it

a) first a process will call a connect() syscall, this connect syscall has an argument sock_addr
b) kernel will reach the tracepoint, and prepares event-info using trace_event_raw_sys_enter and 
pass it to the ebpf program
*/
SEC("tracepoint/syscalls/sys_enter_connect")
int handle_connect(struct trace_event_raw_sys_enter *ctx){

    /*
    sockaddr is argument in connect() syscall, it contains information about the destination addr
    here we are creating a pointer to this sockaddr struct, and this pointer is in ebpf context but
    sockaddr lives in user space memory
    */
    struct sockaddr *uaddr = (struct sockaddr *)ctx->args[1];
    __u16 family = 0;

    /*
    c) bpf_probe_read_user reads the data from user space sa_family copy it to 
    ebpf program's memory 'family' variable

    sa family specify kind of socket address like ipv4, ipv6 etc.

    it is not safe to read the user space memory so we ar copying the data from 
    userspace to kernel space(ebpf memory)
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

    // storing some values like pid, uid, family in ebpf map
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->uid = (__u32)bpf_get_current_uid_gid();

    e->family = family;

    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    /*
    here first we decided kind of the socket, according to that we are fetching the details
    because each socket kind have different struct.
    
    now it is not safe to dereference entire struct in user space from kernel.
    so,
    d) we are copying the data from user space to the ebpf memory stack, complete
    sock addrs struct
    e) and then we are derefrencing the data and storing it in the ebpf map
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
        bpf_probe_read_user(&sin6, sizeof(sin6), uaddr);
        e->port = bpf_ntohs(sin6.sin6_port);
        // ipv6 is stored in the form of array that is we copying the bytes using 
        // function but ipv4 is small and stored in form of a variable so we can store directly.
        __builtin_memcpy(e->addr6, &sin6.sin6_addr, 16);
    }

    // here we are just marking that this space is filled
    bpf_ringbuf_submit(e,0);
    return 0;

}

char LICENSE[] SEC("license") = "GPL";