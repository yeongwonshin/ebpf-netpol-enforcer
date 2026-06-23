BINARY_DIR := bin
ENFORCER := $(BINARY_DIR)/enforcer
POLICYCTL := $(BINARY_DIR)/policyctl
BPF_OBJ_GO := cmd/enforcer/netpol_bpfel.go

.PHONY: all generate build test clean package dry-run vmlinux

all: generate build

vmlinux:
	@if [ ! -f bpf/vmlinux.h ]; then \
		echo "Generating bpf/vmlinux.h from /sys/kernel/btf/vmlinux"; \
		bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h; \
	fi

generate: vmlinux
	cd cmd/enforcer && go generate ./...

build:
	mkdir -p $(BINARY_DIR)
	go build -o $(ENFORCER) ./cmd/enforcer
	go build -o $(POLICYCTL) ./cmd/policyctl

test:
	go test ./pkg/...

dry-run:
	go run ./cmd/policyctl validate -f examples/policies/lab-allow-http.yaml
	go run ./cmd/policyctl compile -f examples/policies/lab-allow-http.yaml -cgroup-id 12345

clean:
	rm -rf $(BINARY_DIR)
	rm -f cmd/enforcer/netpol_bpf*.go cmd/enforcer/netpol_bpf*.o

package:
	zip -r ebpf-netpol-enforcer.zip . -x "*.git*" -x "bin/*" -x "cmd/enforcer/netpol_bpf*.o"
