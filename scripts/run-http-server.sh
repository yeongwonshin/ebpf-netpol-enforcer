#!/usr/bin/env bash
set -euo pipefail

SERVER_NS=${SERVER_NS:-ns-server}
PORT=${PORT:-8080}

if [[ ${EUID} -ne 0 ]]; then
  echo "run as root" >&2
  exit 1
fi

exec ip netns exec "${SERVER_NS}" python3 -m http.server "${PORT}" --bind 10.200.1.20
