# here we are defining BPF_CLANGS because clang is not able to fine asm/types.h which is present 
# in this folder
BPF_CLANGS := -I/usr/include/x86_64-linux-gnu

generate:
	bpf2go -cc clang -cflags "$(BPF_CLANGS)" -go-package main main bpf/main.bpf.c

build:
	go build -o main .

clean:
	rm -f main
	rm -f *_bpfel.go *_bpfeb.go
	rm -f *.o