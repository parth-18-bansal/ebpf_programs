#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

/*
__uint and __type are macros

__uint(name,val) int (*name)[val] => name is a pointer to an array, which contains val number of integers
__type(name,val) typeof(val) *name => name is a pointer to variable of type val.

a) here we are defining a map, but map can be created using different data structures like hash tables,
arrays, LRU hashtable, per-cpu hash table, per-cpu array. so with __uint(type, BPF_MAP_TYPE_HASH); 
we are saying that we want to create a map using hash table
b) key will store the process id and value will store the number of time a process call open.
*/
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries,1024);            // how many max number of element this map can have.
    __type(key, u32);                     // keys in the map will be of type unsigned 32 bit integers
    __type(value,u64);                   // values is of type 64 bit integer
} open_count SEC(".maps");


// run this whenever a process calls openat()
SEC("tracepoint/syscalls/sys_enter_openat")
int count_open(void *ctx){
    // getting tgid
    u32 pid = bpf_get_current_pid_tgid() >> 32;

    u64 one = 1;

    // checking if particular pid exists or not in map
    // and this functions returns the address of the value
    u64 *count = bpf_map_lookup_elem(&open_count, &pid);

    if(count){
        // this fetch the current value that is stored at count and increase the value by 1
        __sync_fetch_and_add(count, 1);
    }
    // if we do not have that pid then create a new key
    else{
        bpf_map_update_elem(&open_count, &pid, &one, BPF_ANY);
    }

    return 0;
}

char LICENSE[] SEC("license") = "GPL";