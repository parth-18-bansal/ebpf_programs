package main

import (
	"log"
	"os"
	"os/signal"
	
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

func main() {
	// Older kernels limit locked memory; lift it so the program can load
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal(err)
	}

	// Load the compiled bytecode into the kernel (verifier runs here)
	// we do no need to load hello.bpf.o because bpf2go embeded the bytecode in go files.
	//coll, err := ebpf.LoadCollection("hello.bpf.o")
	var objs mainObjects

	if err := loadMainObjects(&objs, nil); err != nil{
		log.Fatalf("loading objects: %v", err)
	}

	// if err != nil {
	// 	log.Fatalf("load: %v", err)
	// }

	defer objs.Close()

	/*
	here function name in coll.Programs should be same as c function.
	*/
	// Attach the "handle_execve" function to the execve tracepoint
	tp, err := link.Tracepoint("syscalls", "sys_enter_execve", objs.HandleExecve, nil)
	if err != nil {
		log.Fatalf("attach: %v", err)
	}
	defer tp.Close() // detaches when main exits

	log.Println("Running. In another terminal: sudo cat /sys/kernel/tracing/trace_pipe")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	<-sig
}