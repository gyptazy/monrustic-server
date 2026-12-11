#!/usr/bin/env bash
# Usage: check_tcp.sh <ip> <port> [timeout]
# Prints a status line with optional perfdata and exits with a Nagios style code.
ip="$1"; port="$2"; timeout="${3:-5}"
if [[ -z "$ip" || -z "$port" ]]; then
  echo "usage: $0 <ip> <port> [timeout]"; exit 3
fi
start=$(date +%s%N)
if timeout "$timeout" bash -c "exec 3<>/dev/tcp/${ip}/${port}" 2>/dev/null; then
  ms=$(( ($(date +%s%N) - start) / 1000000 ))
  echo "TCP port ${port} on ${ip} is open (${ms} ms) | connect=${ms}ms"
  exit 0
fi
echo "TCP port ${port} on ${ip} is not reachable"
exit 2
