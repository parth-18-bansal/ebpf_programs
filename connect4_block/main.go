package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

const cgroupPath = "/sys/fs/cgroup/ebpf-test"


func main() {
	// Command to run inside the cgroup. Default: curl to the blocked IP.
	args := []string{"curl", "-4", "-m", "5", "https://1.1.1.1"}
	if len(os.Args) > 1 {
		args = os.Args[1:]
	}

	if err := run(args); err != nil {
		log.Fatal(err)
	}
}


// run returns errors instead of exiting, so the defers always clean up.
func run(args []string) error {
	signal.Notify(make(chan os.Signal, 1), os.Interrupt)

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

	cgroup v2, we can create a cgroup by just creating a folder in 
	/sys/fs/cgroup/ folder
	*/

	if err := os.MkdirAll(cgroupPath, 0o755); err != nil {
		log.Fatalf("create cgroup: %v", err)
	}

	// deleting the cgroup on ctrl+c
	defer func(){
		if err := os.Remove(cgroupPath); err != nil{
			log.Printf("remove cgroup: %v", err)
		}
	}()
	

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

	// closes the program and unloading the it from kernel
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

	// detaching the cgroup
	defer l.Close()

	log.Printf("attached to %s", cgroupPath)




	/*
	*************************************
	Testing the ebpf program
	************************************
	*/

	// 4. Start the command directly inside the cgroup.
	cg, err := os.Open(cgroupPath)
	if err != nil {
		return fmt.Errorf("open cgroup: %w", err)
	}
	defer cg.Close()

	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{
		UseCgroupFD: true,
		CgroupFD:    int(cg.Fd()),
	}

	log.Printf("running %v", args)
	if err := cmd.Run(); err != nil {
		// Expected for the default curl: its connect() is blocked.
		log.Printf("command failed: %v", err)
	} else {
		log.Print("command succeeded")
	}
	return nil
}