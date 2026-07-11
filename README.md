# eBPF Network Policy Enforcer

A portfolio project that applies network policies at the Pod and process level using eBPF. It recreates, on a smaller scale, Cilium’s core architecture of a **kernel datapath + userspace control plane + declarative policy**.

> Goal: Read YAML policy files, apply IPv4 egress allow/deny rules by IP/CIDR, port, and protocol to cgroup-based subjects, and expose rule hit counters.

## Core Features

- **Pod/Process-level Subject Model**
  - Kernel enforcement is performed using cgroup IDs.
  - Because Kubernetes Pods, containers, and processes ultimately map to cgroups, `subject.type: pod | process | cgroup` is normalized to a cgroup path.
- **IP/CIDR/Port/Protocol Policies**
  - IPv4 CIDR longest-prefix match
  - TCP/UDP destination port matching
  - Protocol and port wildcard support
- **Allow/Deny Rules and Default Action**
  - Configure a default action for each subject
  - Matching rules take precedence; the default action is applied when no rule matches
- **Policy Hit Counters**
  - Store packet and byte counters in eBPF map values
  - Query counters periodically from userspace
- **YAML Policy Parsing**
  - Validate and dry-run policies with `cmd/policyctl`
  - Attach eBPF programs and populate maps with `cmd/enforcer`
- **Isolated Namespace Testing**
  - Includes a Linux network namespace and veth-pair-based lab script
  - Includes sample Kubernetes namespace and Pod manifests

## Directory Structure

```text
ebpf-netpol-enforcer/
├── bpf/                         # eBPF C datapath
│   └── netpol.bpf.c
├── cmd/
│   ├── enforcer/                # eBPF loader/attacher
│   └── policyctl/               # YAML validate/dry-run CLI
├── pkg/
│   ├── cgroup/                  # cgroup path -> cgroup ID resolver
│   ├── policy/                  # YAML parser, validation, and compiler
│   └── rulekey/                 # Shared Go/BPF LPM key encoder
├── examples/
│   ├── policies/                # Sample policies
│   └── k8s/                     # Test namespace manifests
├── scripts/                     # Namespace lab scripts
└── docs/ARCHITECTURE.md
```

## Requirements

- Linux with cgroup v2
- Root privileges or permissions equivalent to `CAP_BPF`, `CAP_NET_ADMIN`, and `CAP_SYS_ADMIN`
- Go 1.22+
- clang/llvm
- bpftool or access to `/sys/kernel/btf/vmlinux`

Ubuntu example:

```bash
sudo apt-get update
sudo apt-get install -y clang llvm make gcc iproute2 bpftool linux-headers-$(uname -r)
```

## Quick Start: Validate Policy Parsing Only

Policy parsing and rule compilation can be tested without root privileges or eBPF.

```bash
go run ./cmd/policyctl validate -f examples/policies/lab-allow-http.yaml

go run ./cmd/policyctl compile \
  -f examples/policies/lab-allow-http.yaml \
  -cgroup-id 12345
```

## Build the eBPF Program

```bash
make generate
make build
```

`make generate` uses `bpf2go` to generate `cmd/enforcer/netpol_bpf*.go`.

## Namespace Lab Workflow

```bash
# 1) Create the test network namespace, veth pair, and cgroup
sudo ./scripts/setup-ns-lab.sh

# 2) Run an HTTP server in the server namespace
sudo ./scripts/run-http-server.sh

# 3) Run the eBPF policy enforcer
sudo ./bin/enforcer \
  -policy examples/policies/lab-allow-http.yaml \
  -cgroup-path /sys/fs/cgroup/ebpf-netpol/client \
  -print-counters

# 4) In another terminal, test from inside the client cgroup and namespace
sudo ./scripts/run-in-cgroup-netns.sh \
  /sys/fs/cgroup/ebpf-netpol/client \
  ns-client \
  curl -v --max-time 2 http://10.200.1.20:8080

# 5) Verify deny behavior on a non-allowed port
sudo ./scripts/run-in-cgroup-netns.sh \
  /sys/fs/cgroup/ebpf-netpol/client \
  ns-client \
  nc -vz -w 2 10.200.1.20 9090
```

Cleanup:

```bash
sudo ./scripts/cleanup-ns-lab.sh
```

## Policy Example

```yaml
apiVersion: netpol.ebpf.dev/v1alpha1
kind: NetworkPolicy
metadata:
  name: client-allow-http-to-server
spec:
  subject:
    type: process
    name: ns-client-shell
    cgroupPath: /sys/fs/cgroup/ebpf-netpol/client
  direction: egress
  defaultAction: deny
  egress:
    - name: allow-server-http
      action: allow
      toCIDR: 10.200.1.20/32
      protocol: tcp
      ports: [8080]
    - name: allow-dns
      action: allow
      toCIDR: 10.200.1.1/32
      protocol: udp
      ports: [53]
```

## Design Highlights

- Attach the eBPF program to the `cgroup_skb/egress` hook.
- Parse the packet's IPv4 header, L4 protocol, and destination port.
- Identify the subject with `bpf_get_current_cgroup_id()`.
- Use `BPF_MAP_TYPE_LPM_TRIE` for the rule map.
- Encode the key as `cgroup_id + protocol + dport + dst_ip`, allowing exact matching for subject, protocol, and port, while enabling CIDR longest-prefix matching for the destination IP.
- Store the action and hit counters in the map value.

For more details, see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Current Scope and Limitations

This project is an MVP intended for portfolio and learning purposes.

- Focused on IPv4 egress
- Focused on TCP/UDP destination ports
- Does not include a Kubernetes watcher; attachment is based on cgroup paths
- Does not include production CNI features such as identity allocation, service translation, conntrack, or L7 policy

## Extension Ideas

- Add a Kubernetes informer to resolve Pod label selectors to cgroup paths automatically
- Add an ingress TC hook
- Add per-namespace policy precedence
- Add a DNS/FQDN policy cache
- Add a Prometheus exporter
- Add a ring-buffer-based deny-event audit log
- Add debug commands integrated with `bpftool map dump`
