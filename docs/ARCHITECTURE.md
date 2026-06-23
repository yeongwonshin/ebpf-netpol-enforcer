# Architecture

## 1. 문제 정의

일반적인 Kubernetes NetworkPolicy는 Pod 단위 통신 제어를 목표로 하지만, 실제 커널 레벨에서는 packet이 지나가는 hook과 workload identity를 연결해야 합니다. 이 프로젝트는 그 연결을 단순화하여 **cgroup ID를 workload identity로 사용**합니다.

```text
YAML policy
   │
   ▼
policy parser / validator
   │
   ▼
compiled rule keys
   │
   ▼
eBPF maps ───────────────┐
   │                      │
   ▼                      │
cgroup_skb egress program│
   │                      │
   ▼                      │
allow/drop + hit counter ◄┘
```

## 2. Subject model

정책 YAML은 다음 subject type을 받습니다.

- `cgroup`: 이미 알고 있는 cgroup path에 직접 적용
- `process`: 특정 프로세스 또는 프로세스 그룹을 cgroup에 넣고 적용
- `pod`: Kubernetes Pod가 속한 cgroup을 찾아 적용하는 확장 포인트

MVP에서는 세 타입 모두 최종적으로 `subject.cgroupPath`를 필요로 합니다.

## 3. Hook 선택

### 사용 hook

- `SEC("cgroup_skb/egress")`
- attach type: `BPF_CGROUP_INET_EGRESS`

### 이유

- process/pod와 cgroup identity를 직접 연결하기 쉽습니다.
- egress 정책을 workload 경계에서 적용할 수 있습니다.
- XDP보다 process context와 연결하기 쉽고, TC보다 subject isolation 설명이 명확합니다.

### trade-off

- XDP만큼 early drop은 아닙니다.
- ingress까지 완성하려면 TC ingress 또는 peer cgroup/endpoint mapping이 추가로 필요합니다.

## 4. Map design

### `policy_rules`: LPM trie

```c
struct rule_key {
    __u32 prefixlen;
    __u8  data[15];
};

// data layout
// [0..7]   cgroup_id, big-endian
// [8]      protocol, 0 means wildcard
// [9..10]  destination port, big-endian, 0 means wildcard
// [11..14] destination IPv4 address, big-endian
```

Prefix length:

```text
64 bits cgroup_id + 8 bits protocol + 16 bits dport + CIDR prefix
```

예를 들어 `cgroup=123`, `tcp`, `port=8080`, `10.200.1.20/32`는 prefix length가 `64 + 8 + 16 + 32 = 120`입니다.

`10.200.1.0/24`는 `64 + 8 + 16 + 24 = 112`입니다.

### wildcard 전략

BPF program은 다음 순서로 lookup합니다.

1. exact protocol + exact port
2. exact protocol + wildcard port
3. wildcard protocol + wildcard port

이 구조 덕분에 map key는 단순하게 유지하면서도 현실적인 allow/deny 정책을 표현할 수 있습니다.

### `default_actions`: hash map

```text
key:   cgroup_id
value: action, allow or deny
```

rule 미매칭 시 subject default action을 적용합니다. default action이 설정되지 않은 cgroup은 fail-open으로 allow합니다. 운영 환경에서는 fail-closed로 바꿀 수 있습니다.

## 5. Hit counter

`policy_rules` value는 다음 필드를 가집니다.

```c
struct rule_value {
    __u8 action;
    __u8 pad[7];
    __u64 packets;
    __u64 bytes;
};
```

packet이 rule에 match되면 BPF program이 `packets`, `bytes`를 atomic add합니다. 유저스페이스 enforcer는 자신이 넣은 key 목록을 주기적으로 lookup하여 counter를 출력합니다.

## 6. Control plane flow

1. YAML policy load
2. schema validation
3. cgroup path resolve
4. cgroup inode/id 획득
5. rule normalize
   - protocol string -> number
   - CIDR string -> IPv4 prefix
   - empty port list -> wildcard port
6. LPM key encode
7. BPF object load
8. cgroup attach
9. maps populate
10. signal 수신 전까지 counter loop

## 7. Namespace lab

테스트 lab은 다음 형태입니다.

```text
ns-client                         ns-server
  10.200.1.10/24  ── veth ── 10.200.1.20/24
       │
       └── /sys/fs/cgroup/ebpf-netpol/client
```

client namespace 안에서 실행되는 curl process를 client cgroup에 넣고, enforcer는 그 cgroup에 egress policy를 적용합니다.

## 8. 포트폴리오 어필 포인트

면접/README에서 다음 키워드를 강조할 수 있습니다.

- eBPF hook 선택 근거: XDP/TC/cgroup_skb trade-off
- workload identity를 cgroup ID로 모델링
- LPM trie를 이용한 CIDR match
- map value counter를 이용한 observability
- YAML control plane과 kernel datapath 분리
- Cilium류 CNI가 하는 일을 작은 범위로 재현

## 9. Roadmap

- Kubernetes informer 기반 Pod watcher
- Pod label selector -> cgroup path resolver
- TC ingress policy
- deny event ringbuf
- Prometheus metrics endpoint
- IPv6 support
- conntrack-aware established flow allow
