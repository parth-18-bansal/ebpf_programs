package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"
	
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

const cgroupPath = "/sys/fs/cgroup/ebpf-test"

func main() {
	/*
	***************************
	REMOVE MEMORY LOCK LIMIT
	***************************
	*/
	
	// helps old kernels load ebpf programs by removing the memlock resource limit
	
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("removing memlock: %v", err)
	}


	/*
	***************************
	Cgroup Creation
	***************************
	*/

	if err := os.MkdirAll(cgroupPath, 0o755); err != nil {
		log.Fatalf("create cgroup: %v", err)
	}

	/*
	***************************
	LOAD eBPF objects
	***************************
	*/

	// Load the compiled bytecode into the kernel (verifier runs here)
	var objs cgroupConnectObjects

	if err := loadCgroupConnectObjects(&objs, nil); err != nil{
		log.Fatalf("loading objects: %v", err)
	}

	defer objs.Close()

	/*
	*************************************
	ATTACH eBPF PROGRAM to Cgroup
	************************************
	*/

	// Attach it to the cgroup.
	l, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgroupPath,
		Attach:  ebpf.AttachCGroupInet4Connect,
		Program: objs.BlockConnect4,
	})
	if err != nil {
		log.Fatalf("attach cgroup: %v", err)
	}
	defer l.Close()



	
	log.Printf("attached to %s, press Ctrl+C to stop", cgroupPath)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	log.Println("detaching")
}