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
	"time"
	
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/cilium/ebpf/ringbuf"
)

const (
	afInet = 2
	afInet6 = 6

	evConnect = 1
	evConnectFail = 2
	evAccept = 3
	evClose = 4
)

// Mirrors struct event in tcp.bpf.c (104 bytes, no hidden padding).
type event struct {
	TsNs       uint64
	LatencyNs  uint64
	DurationNs uint64
	RxBytes    uint64
	TxBytes    uint64
	Pid        uint32
	Sport      uint16
	Dport      uint16
	Family     uint16
	Type       uint8
	Direction  uint8
	OldState   uint8
	NewState   uint8
	_          [2]byte
	Saddr      [16]byte
	Daddr      [16]byte
	Comm       [16]byte
}

var tcpStates = map[uint8]string{
	1: "ESTABLISHED", 2: "SYN_SENT", 3: "SYN_RECV", 4: "FIN_WAIT1",
	5: "FIN_WAIT2", 6: "TIME_WAIT", 7: "CLOSE", 8: "CLOSE_WAIT",
	9: "LAST_ACK", 10: "LISTEN", 11: "CLOSING", 12: "NEW_SYN_RECV",
}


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
	var objs tcpObjects

	if err := loadTcpObjects(&objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			log.Fatalf("verifier error: %+v", ve)
		}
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
	tp, err := link.Tracepoint("sock", "inet_sock_set_state", objs.HandelSetState, nil)
	if err != nil {
		log.Fatalf("attach tracepoint %v", err)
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

	fmt.Printf("%-8s %-12s %-7s %-16s %-50s %s\n","TIME", "EVENT", "PID", "COMM", "CONNECTION", "DETAILS")

	// reading the event of ebpf map
	var e event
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

		printEvent(&e)
	}
}

func printEvent(e *event) {
	pid, comm := fmt.Sprint(e.Pid), cstr(e.Comm[:])
	if e.Pid == 0 { // inbound: kernel created the socket in softirq, no owning process yet
		pid, comm = "-", "-"
	}

	conn := addr(e.Family, e.Saddr, e.Sport) + " -> " + addr(e.Family, e.Daddr, e.Dport)
	now := time.Now().Format("15:04:05")

	var name, details string
	switch e.Type {
	case evConnect:
		name = "CONNECT"
		details = "latency=" + dur(e.LatencyNs)
	case evAccept:
		name = "ACCEPT"
		details = "latency=" + dur(e.LatencyNs)
	case evConnectFail:
		name = "CONN_FAIL"
		details = fmt.Sprintf("after=%s (%s->%s)", dur(e.LatencyNs),
			tcpStates[e.OldState], tcpStates[e.NewState])
	case evClose:
		name = "CLOSE"
		details = fmt.Sprintf("duration=%s rx=%d tx=%d (from %s)",
			dur(e.DurationNs), e.RxBytes, e.TxBytes, tcpStates[e.OldState])
	default:
		name = fmt.Sprintf("TYPE_%d", e.Type)
	}

	fmt.Printf("%-8s %-12s %-7s %-16s %-50s %s\n", now, name, pid, comm, conn, details)
}

// creating ip address in human readable form
func addr(family uint16, b [16]byte, port uint16) string {
	var a netip.Addr
	if family == afInet {
		a = netip.AddrFrom4([4]byte(b[:4]))
	} else {
		a = netip.AddrFrom16(b)
	}
	return netip.AddrPortFrom(a, port).String()
}

func dur(ns uint64) string {
	return time.Duration(ns).Round(time.Microsecond).String()
}

// creating go string
func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}