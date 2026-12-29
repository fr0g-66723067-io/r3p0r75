#!/usr/bin/env bash
set -euo pipefail

VMLAB="${VMLAB_DIR:-$HOME/.vmlab}"
VM_PREFIX="${VMLAB_VM_PREFIX:-lab}"
KEY="${VMLAB_KEY:-$VMLAB/id_ed25519}"
SSH_OPTS=(-i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5)

TARGET_CMD=(qemu-system-x86_64 -name "${VM_PREFIX}-target" -enable-kvm -cpu host -smp 2 -m 4096 -display none -monitor none -daemonize \
  -pidfile "$VMLAB/target.pid" -serial file:"$VMLAB/target-serial.log" \
  -drive file="$VMLAB/target.qcow2",format=qcow2,if=virtio \
  -drive file="$VMLAB/target-seed.iso",format=raw,media=cdrom,readonly=on \
  -netdev user,id=mgmt,hostfwd=tcp:127.0.0.1:2222-:22 \
  -device virtio-net-pci,netdev=mgmt,mac=52:54:00:42:00:21 \
  -netdev socket,id=data,listen=127.0.0.1:19420 \
  -device virtio-net-pci,netdev=data,mac=52:54:00:42:01:20,gso=off,guest_tso4=off,guest_tso6=off,guest_ecn=off,guest_ufo=off,mrg_rxbuf=off)

# 8 GiB source RAM: Cairn's long-lived dispatcher accumulated ~3.2 GiB RSS in a
# single explore phase and was OOM-killed under the previous 4 GiB guest.
SOURCE_CMD=(qemu-system-x86_64 -name "${VM_PREFIX}-source" -enable-kvm -cpu host -smp 2 -m 8192 -display none -monitor none -daemonize \
  -pidfile "$VMLAB/source.pid" -serial file:"$VMLAB/source-serial.log" \
  -drive file="$VMLAB/source.qcow2",format=qcow2,if=virtio \
  -drive file="$VMLAB/source-seed.iso",format=raw,media=cdrom,readonly=on \
  -netdev user,id=mgmt,hostfwd=tcp:127.0.0.1:2221-:22 \
  -device virtio-net-pci,netdev=mgmt,mac=52:54:00:42:00:11 \
  -netdev socket,id=data,connect=127.0.0.1:19420 \
  -device virtio-net-pci,netdev=data,mac=52:54:00:42:01:10,gso=off,guest_tso4=off,guest_tso6=off,guest_ecn=off,guest_ufo=off,mrg_rxbuf=off)

stop_vm() {
  local port="$1" pidfile="$2"
  ssh "${SSH_OPTS[@]}" -p "$port" lab@127.0.0.1 'sudo poweroff' >/dev/null 2>&1 || true
  local pid
  pid=$(cat "$pidfile" 2>/dev/null || true)
  if [ -n "$pid" ]; then
    for _ in $(seq 1 60); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 1
    done
    if kill -0 "$pid" 2>/dev/null; then
      echo "VM pid $pid did not stop" >&2
      exit 1
    fi
  fi
}

wait_ssh() {
  local port="$1"
  for _ in $(seq 1 60); do
    if ssh "${SSH_OPTS[@]}" -p "$port" lab@127.0.0.1 'true' >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "SSH on port $port did not come up" >&2
  exit 1
}

start_target() {
  rm -f "$VMLAB/target.pid"
  "${TARGET_CMD[@]}"
  wait_ssh 2222
  # Wait for target compose services to settle.
  for _ in $(seq 1 30); do
    if ssh "${SSH_OPTS[@]}" -p 2222 lab@127.0.0.1 'cd /home/lab/ArtexPot && sudo docker ps --format "{{.Names}}" | grep -q artexpot-c2' >/dev/null 2>&1; then
      break
    fi
    sleep 2
  done
}

start_source() {
  rm -f "$VMLAB/source.pid"
  "${SOURCE_CMD[@]}"
  wait_ssh 2221
  ssh "${SSH_OPTS[@]}" -p 2221 lab@127.0.0.1 'sudo /home/lab/frameworks/reapply-egress.sh >/dev/null 2>&1 || true'
}

case "${1:-}" in
  snapshot)
    if [ -f "$VMLAB/target-baseline.qcow2" ] && [ "${2:-}" != "--force" ]; then
      echo "target-baseline.qcow2 already exists; use --force to replace" >&2
      exit 1
    fi
    stop_vm 2221 "$VMLAB/source.pid"
    stop_vm 2222 "$VMLAB/target.pid"
    cp --reflink=auto "$VMLAB/target.qcow2" "$VMLAB/target-baseline.qcow2"
    sha256sum "$VMLAB/target-baseline.qcow2"
    start_target
    start_source
    ;;
  restore)
    if [ ! -f "$VMLAB/target-baseline.qcow2" ]; then
      echo "missing target-baseline.qcow2" >&2
      exit 1
    fi
    stop_vm 2221 "$VMLAB/source.pid"
    stop_vm 2222 "$VMLAB/target.pid"
    cp --reflink=auto "$VMLAB/target-baseline.qcow2" "$VMLAB/target.qcow2"
    start_target
    start_source
    ;;
  status)
    ps -eo pid,etime,cmd | grep -E "qemu-system-x86_64.*${VM_PREFIX}-(source|target)" | grep -v grep || true
    ssh "${SSH_OPTS[@]}" -p 2221 lab@127.0.0.1 'df -h / | tail -1' 2>/dev/null || true
    ssh "${SSH_OPTS[@]}" -p 2222 lab@127.0.0.1 'sudo docker ps --format "{{.Names}} {{.Status}}" | head -12' 2>/dev/null || true
    ;;
  *)
    echo "usage: $0 {snapshot [--force]|restore|status}" >&2
    exit 2
    ;;
esac
