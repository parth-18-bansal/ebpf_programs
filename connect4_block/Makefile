export PATH := $(PATH):$(shell go env GOPATH)/bin

vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

go-init:
	go mod init cgroupconnect
	go get github.com/cilium/ebpf

bpf2go:
	bpf2go -go-package main cgroupConnect connect4_block.bpf.c -- -I.

build:
	go build -o main .

see-map:
	sudo bpftool map dump name events

clean:
	rm -f main
	rm -f *_bpfel.go *_bpfeb.go
	rm -f *.o
