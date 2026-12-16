package main

import (
	"log"
	"os"
	"os/signal"
	
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

func main() {
	/*
	***************************
	REMOVE MEMORY LOCK LIMIT
	***************************
	*/
	
	// helps old kernels load ebpf programs by removing the memlock resource limit
	
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal(err)
	}

	/*
	***************************
	LOAD eBPF objects
	***************************
	*/

	// Load the compiled bytecode into the kernel (verifier runs here)
	// we do no need to load hello.bpf.o because bpf2go embeded the bytecode in go files.
	//coll, err := ebpf.LoadCollection("hello.bpf.o")
	var objs openatObjects

	if err := loadOpenatObjects(&objs, nil); err != nil{
		log.Fatalf("loading objects: %v", err)
	}

	defer objs.Close()

	/*
	***************************
	ATTACH eBPF PROGRAM
	***************************
	*/

	/*
	here function name in coll.Programs should be same as c function.
	*/
	// Attach the "handle_execve" function to the execve tracepoint
	tp, err := link.Tracepoint("syscalls", "sys_enter_openat", objs.CountOpen, nil)
	if err != nil {
		log.Fatalf("attach: %v", err)
	}
	defer tp.Close() // detaches when main exits

	log.Println("Running. In another terminal: sudo cat /sys/kernel/tracing/trace_pipe")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	<-sig  // keeps the program running
}