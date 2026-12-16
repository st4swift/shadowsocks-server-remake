#!/bin/sh
set -eu

# Tune fq qdisc flow_limit on the primary egress NIC (default: auto-detect, flow_limit=1000).
# Eliminates single-flow fq tail drops (default 100p) during high-throughput UDP/QUIC bursts
# while preserving BBR pacing. Supports both multi-queue (mq) and single-queue virtual NICs.

DEV="${1:-auto}"
FLOW_LIMIT="${2:-1000}"

if [ "$DEV" = "auto" ] || [ -z "$DEV" ]; then
    DEV="$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
    if [ -z "$DEV" ]; then
        DEV="$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
    fi
    if [ -z "$DEV" ]; then
        DEV="eth0"
    fi
fi

if [ ! -d "/sys/class/net/${DEV}" ]; then
    echo "[WARN] Interface '${DEV}' not found; skipping fq flow_limit tuning." >&2
    exit 0
fi

if tc qdisc show dev "$DEV" | grep -q '^qdisc mq '; then
    if ! tc qdisc show dev "$DEV" | grep -q '^qdisc mq 1: root'; then
        tc qdisc replace dev "$DEV" root handle 1: mq
    fi
    for q in /sys/class/net/"$DEV"/queues/tx-*; do
        [ -d "$q" ] || continue
        idx="$(basename "$q" | sed 's/^tx-//')"
        parent=$((idx + 1))
        tc qdisc replace dev "$DEV" parent "1:${parent}" fq flow_limit "$FLOW_LIMIT"
    done
else
    tc qdisc replace dev "$DEV" root fq flow_limit "$FLOW_LIMIT"
fi
