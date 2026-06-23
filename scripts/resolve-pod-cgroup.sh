#!/usr/bin/env bash
set -euo pipefail

cat <<'MSG'
This MVP enforces by cgroup path. In Kubernetes, a production controller would resolve:
  namespace/pod labels -> container runtime task -> cgroup path -> cgroup id

Useful manual hints:
  kubectl get pod -n <ns> <pod> -o jsonpath='{.status.containerStatuses[0].containerID}'
  crictl inspect <container-id> | jq '.info.runtimeSpec.linux.cgroupsPath'
  find /sys/fs/cgroup -path '*<pod-uid>*' -maxdepth 8
MSG
