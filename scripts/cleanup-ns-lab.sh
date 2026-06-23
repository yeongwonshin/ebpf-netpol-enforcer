#!/usr/bin/env bash
set -euo pipefail

CLIENT_NS=${CLIENT_NS:-ns-client}
SERVER_NS=${SERVER_NS:-ns-server}
CGROUP_ROOT=${CGROUP_ROOT:-/sys/fs/cgroup/ebpf-netpol}

if [[ ${EUID} -ne 0 ]]; then
  echo "run as root" >&2
  exit 1
fi

ip netns del "${CLIENT_NS}" 2>/dev/null || true
ip netns del "${SERVER_NS}" 2>/dev/null || true
rmdir "${CGROUP_ROOT}/client" 2>/dev/null || true
rmdir "${CGROUP_ROOT}" 2>/dev/null || true

echo "cleaned lab namespaces and cgroups"
