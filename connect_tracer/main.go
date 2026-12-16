package main

import (
	"log"
	"os"
	"os/signal"
	"fmt"
	"syscall"
	"net/netip"
	"errors"
	"bytes"
	"encoding/binary"
	
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/cilium/ebpf/ringbuf"
)

const (
	afInet = 2
	afInet6 = 6
)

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
	LOAD eBPF objects
	***************************
	*/

	// Load the compiled bytecode into the kernel (verifier runs here)
	var objs connectObjects

	if err := loadConnectObjects(&objs, nil); err != nil{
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
	tp, err := link.Tracepoint("syscalls", "sys_enter_connect", objs.HandleConnect, nil)
	if err != nil {
		log.Fatalf("attach: %v", err)
	}
	defer tp.Close() // detaches when main exits


	/*
	********************************
	Getting the reference of eBPF map
	********************************
	*/

	// objs.Events is a fd of the events ebpf map, ebpf map is in the kernel mem
	// here we are just creating a reading reference of that map
	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		log.Fatalf("opening ringbuf reader: %v", err)
	}
	defer rd.Close()


	// Close the reader on ctrl+c
	stopper := make(chan os.Signal, 1)
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stopper
		rd.Close()
	}()

	fmt.Printf("%-8s %-6s %-16s %s\n", "PID", "UID", "COMM", "DEST")

	// reading the event of ebpf map
	var e connectEvent
	for {
		record, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			log.Printf("reading ringbuf: %v", err)
			continue
		}

		if err := binary.Read(bytes.NewReader(record.RawSample), binary.NativeEndian, &e); err != nil {
			log.Printf("decoding event: %v", err)
			continue
		}

		fmt.Printf("%-8d %-6d %-16s %s\n", e.Pid, e.Uid, commString(e.Comm), destString(&e))
	}
}

func destString(e *connectEvent) string {
	var ip netip.Addr
	switch e.Family {
	case afInet:
		// addr4 is in network byte order; writing it back with native
		// endianness restores the original byte sequence.
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], e.Addr4)
		ip = netip.AddrFrom4(b)
	case afInet6:
		ip = netip.AddrFrom16(e.Addr6)
	default:
		return "?"
	}
	return netip.AddrPortFrom(ip, e.Port).String()
}

// bpf2go turns C 'char' arrays into [N]int8.
func commString(c [16]int8) string {
	b := make([]byte, 0, len(c))
	for _, ch := range c {
		if ch == 0 {
			break
		}
		b = append(b, byte(ch))
	}
	return string(b)
}