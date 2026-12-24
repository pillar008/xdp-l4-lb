ARCH := $(shell uname -m)
PREFIX ?= /usr/local
BPF_SRC := bpf/xdp_lb.c
BPF_OBJ := bpf/xdp_lb.bpf.o
CTL_BIN := lb-ctl/target/release/lb-ctl

.PHONY: build install demo-up demo-down stats clean

build:
	clang -O2 -g -target bpf -I/usr/include/$(ARCH)-linux-gnu -c $(BPF_SRC) -o $(BPF_OBJ)
	cargo build --release --manifest-path lb-ctl/Cargo.toml

install: build
	install -Dm755 $(CTL_BIN) $(PREFIX)/bin/lb-ctl
	install -Dm644 $(BPF_OBJ) $(PREFIX)/share/xdp-l4-lb/xdp_lb.bpf.o
	install -Dm755 scripts/up.sh $(PREFIX)/share/xdp-l4-lb/up.sh

demo-up:
	sudo ./scripts/up.sh

stats:
	sudo lb-ctl stats --once

demo-down:
	-sudo ip netns del ns-client ns-lb ns-be1 ns-be2 2>/dev/null || true
	-sudo rm -rf /sys/fs/bpf/xdp_lb

clean:
	rm -f $(BPF_OBJ)
	cargo clean --manifest-path lb-ctl/Cargo.toml
