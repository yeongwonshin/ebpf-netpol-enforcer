#!/usr/bin/env bash
set -euo pipefail

CLIENT_NS=${CLIENT_NS:-ns-client}
SERVER_NS=${SERVER_NS:-ns-server}
CGROUP_ROOT=${CGROUP_ROOT:-/sys/fs/cgroup/ebpf-netpol}
CLIENT_CGROUP=${CLIENT_CGROUP:-${CGROUP_ROOT}/client}

require_root() {
  if [[ ${EUID} -ne 0 ]]; then
    echo "run as root" >&2
    exit 1
  fi
}

require_root

ip netns del "${CLIENT_NS}" 2>/dev/null || true
ip netns del "${SERVER_NS}" 2>/dev/null || true

ip netns add "${CLIENT_NS}"
ip netns add "${SERVER_NS}"

ip link add veth-client type veth peer name veth-server
ip link set veth-client netns "${CLIENT_NS}"
ip link set veth-server netns "${SERVER_NS}"

ip -n "${CLIENT_NS}" addr add 10.200.1.10/24 dev veth-client
ip -n "${SERVER_NS}" addr add 10.200.1.20/24 dev veth-server

ip -n "${CLIENT_NS}" link set lo up
ip -n "${SERVER_NS}" link set lo up
ip -n "${CLIENT_NS}" link set veth-client up
ip -n "${SERVER_NS}" link set veth-server up

mkdir -p "${CLIENT_CGROUP}"

cat <<MSG
created lab:
  client namespace: ${CLIENT_NS}      10.200.1.10/24
  server namespace: ${SERVER_NS}      10.200.1.20/24
  client cgroup:    ${CLIENT_CGROUP}

next:
  sudo ./scripts/run-http-server.sh
  sudo ./bin/enforcer -policy examples/policies/lab-allow-http.yaml -cgroup-path ${CLIENT_CGROUP} -print-counters
MSG
