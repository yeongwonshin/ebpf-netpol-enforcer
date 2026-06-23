# eBPF Network Policy Enforcer

Pod/Process 단위 네트워크 정책을 eBPF로 적용하는 포트폴리오 프로젝트입니다. Cilium의 핵심 아이디어인 **커널 데이터패스 + 유저스페이스 컨트롤 플레인 + 선언형 정책** 구조를 작게 재현합니다.

> 목표: YAML 정책 파일을 읽어 cgroup 단위 subject에 대해 IPv4 egress 트래픽의 IP/CIDR/port/protocol allow/deny 정책을 적용하고, rule hit counter를 조회합니다.

## 핵심 기능

- **Pod/Process 단위 subject 모델**
  - 실제 커널 enforcement는 cgroup ID 기준으로 수행합니다.
  - Kubernetes Pod, 컨테이너, 프로세스는 cgroup으로 귀결되므로 `subject.type: pod | process | cgroup`을 모두 cgroup path로 normalize합니다.
- **IP/CIDR/port/protocol 정책**
  - IPv4 CIDR longest-prefix match
  - TCP/UDP destination port match
  - protocol wildcard, port wildcard 지원
- **allow/deny rule + default action**
  - subject별 default action 설정
  - rule match 우선, 미매칭 시 default action 적용
- **policy hit counter**
  - eBPF map value에 packets/bytes counter 저장
  - 유저스페이스에서 주기적으로 조회
- **YAML 정책 파일 파싱**
  - `cmd/policyctl`로 validate/dry-run 가능
  - `cmd/enforcer`로 실제 eBPF attach 및 map populate
- **테스트용 namespace 격리**
  - Linux network namespace + veth pair 기반 lab 스크립트 제공
  - Kubernetes namespace/pod 샘플 매니페스트 제공

## 디렉토리 구조

```text
ebpf-netpol-enforcer/
├── bpf/                         # eBPF C datapath
│   └── netpol.bpf.c
├── cmd/
│   ├── enforcer/                # eBPF loader/attacher
│   └── policyctl/               # YAML validate/dry-run CLI
├── pkg/
│   ├── cgroup/                  # cgroup path -> cgroup id resolver
│   ├── policy/                  # YAML parser, validation, compiler
│   └── rulekey/                 # Go/BPF shared LPM key encoder
├── examples/
│   ├── policies/                # sample policies
│   └── k8s/                     # test namespace manifests
├── scripts/                     # namespace lab scripts
└── docs/ARCHITECTURE.md
```

## 요구사항

- Linux with cgroup v2
- root 또는 `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`에 준하는 권한
- Go 1.22+
- clang/llvm
- bpftool 또는 `/sys/kernel/btf/vmlinux` 사용 가능 환경

Ubuntu 예시:

```bash
sudo apt-get update
sudo apt-get install -y clang llvm make gcc iproute2 bpftool linux-headers-$(uname -r)
```

## 빠른 시작: 정책 파싱만 확인

정책 파싱과 rule compile 결과는 root/eBPF 없이 확인할 수 있습니다.

```bash
go run ./cmd/policyctl validate -f examples/policies/lab-allow-http.yaml

go run ./cmd/policyctl compile \
  -f examples/policies/lab-allow-http.yaml \
  -cgroup-id 12345
```

## eBPF 빌드

```bash
make generate
make build
```

`make generate`는 `bpf2go`를 통해 `cmd/enforcer/netpol_bpf*.go` 파일을 생성합니다.

## Namespace lab 실행 흐름

```bash
# 1) 테스트용 network namespace, veth, cgroup 생성
sudo ./scripts/setup-ns-lab.sh

# 2) 서버 namespace에서 HTTP 서버 실행
sudo ./scripts/run-http-server.sh

# 3) eBPF policy enforcer 실행
sudo ./bin/enforcer \
  -policy examples/policies/lab-allow-http.yaml \
  -cgroup-path /sys/fs/cgroup/ebpf-netpol/client \
  -print-counters

# 4) 다른 터미널에서 client cgroup + namespace 안에서 테스트
sudo ./scripts/run-in-cgroup-netns.sh \
  /sys/fs/cgroup/ebpf-netpol/client \
  ns-client \
  curl -v --max-time 2 http://10.200.1.20:8080

# 5) deny 확인 예시: 허용되지 않은 포트
sudo ./scripts/run-in-cgroup-netns.sh \
  /sys/fs/cgroup/ebpf-netpol/client \
  ns-client \
  nc -vz -w 2 10.200.1.20 9090
```

정리:

```bash
sudo ./scripts/cleanup-ns-lab.sh
```

## 정책 예시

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

## 설계 포인트

- `cgroup_skb/egress` hook에 eBPF program을 attach합니다.
- packet의 IPv4 header, L4 protocol, destination port를 파싱합니다.
- `bpf_get_current_cgroup_id()`로 subject를 식별합니다.
- rule map은 `BPF_MAP_TYPE_LPM_TRIE`입니다.
- key는 `cgroup_id + protocol + dport + dst_ip` 순서로 encode하여 subject/protocol/port는 exact match, dst_ip는 CIDR longest-prefix match가 가능하도록 구성했습니다.
- value에는 action과 hit counter를 저장합니다.

자세한 내용은 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)를 참고하세요.

## 현재 범위와 한계

이 프로젝트는 포트폴리오/학습용 MVP입니다.

- IPv4 egress 중심 구현
- TCP/UDP destination port 중심
- Kubernetes watcher는 포함하지 않고, cgroup path 기반으로 attach
- production CNI처럼 identity allocation, service translation, conntrack, L7 policy는 포함하지 않음

## 확장 아이디어

- Kubernetes informer 추가: Pod label selector -> cgroup path 자동 resolve
- ingress TC hook 추가
- per-namespace policy precedence
- DNS/FQDN policy cache
- Prometheus exporter 추가
- ringbuf 기반 deny event audit log
- bpftool map dump와 연동한 debug command
