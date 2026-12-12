export PATH := $(PATH):$(shell go env GOPATH)/bin

vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

go-init:
	go mod init openat
	go get github.com/cilium/ebpf

bpf2go:
	bpf2go -go-package main openat bpf/count-open.c

build:
	go build -o main .

see-map:
	sudo bpftool map dump name open_count

clean:
	rm -f main
	rm -f *_bpfel.go *_bpfeb.go
	rm -f *.o
