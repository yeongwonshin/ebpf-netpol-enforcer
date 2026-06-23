#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 3 ]]; then
  echo "usage: $0 <cgroup-path> <netns> <command> [args...]" >&2
  exit 2
fi

if [[ ${EUID} -ne 0 ]]; then
  echo "run as root" >&2
  exit 1
fi

CGROUP_PATH=$1
NETNS=$2
shift 2

mkdir -p "${CGROUP_PATH}"

# Move this shell into the cgroup; the exec'd command inherits it.
echo $$ > "${CGROUP_PATH}/cgroup.procs"
exec ip netns exec "${NETNS}" "$@"
