#!/usr/bin/env bash

# Ingress ICMP echo replies must carry the process of the local ping socket.
#
# ICMP has no ports and the echo id is chosen by the application (it is not
# exposed on the socket), so parse_skb_l4() uses the echo id as the flow key
# and the egress request is remembered by (local address, echo id) for the
# ingress reply.
#
# With --pname, packets without process info are dropped, so the reply shows
# up only if the ingress attribution works.
#
# The socket-filter backend is not covered: its egress tap has no socket
# context, so the echo id can never be associated with the ping process there.
# CI skips this test for that backend.

set -ex

NS1="icmp_test_ns1"
NS2="icmp_test_ns2"
LOCAL_IP="10.34.0.1"
PEER_IP="10.34.0.2"
DEV="ipv"
CMD="$1"
FILE_PREFIX="/tmp/ptcpdump_icmp_pid"
FNAME="${FILE_PREFIX}.pcapng"
LNAME="${FILE_PREFIX}.log"
PTCPDUMP_PID=""

cleanup() {
    if [ -n "${PTCPDUMP_PID}" ] && kill -0 "${PTCPDUMP_PID}" 2>/dev/null; then
        kill "${PTCPDUMP_PID}" 2>/dev/null || true
        wait "${PTCPDUMP_PID}" 2>/dev/null || true
    fi
    ip netns del "$NS1" 2>/dev/null || true
    ip netns del "$NS2" 2>/dev/null || true
    rm -f "${FILE_PREFIX}"* || true
}

setup_veth() {
    # leftovers of an earlier, killed run would make `ip netns add` fail
    cleanup
    which ping || (apt update || true && apt install -y iputils-ping)
    ip netns add "$NS1"
    ip netns add "$NS2"
    ip link add "${DEV}1" netns "$NS1" type veth peer name "${DEV}2" netns "$NS2"
    ip -n "$NS1" addr add "$LOCAL_IP/24" dev "${DEV}1"
    ip -n "$NS2" addr add "$PEER_IP/24" dev "${DEV}2"
    ip -n "$NS1" link set "${DEV}1" up
    ip -n "$NS2" link set "${DEV}2" up
}

start_ptcpdump() {
    rm -f "${FNAME}" "${LNAME}"
    timeout 60s "${CMD}" -i "${DEV}1" ${PTCPDUMP_EXTRA_ARGS} --netns "$NS1" -v --print \
        -w "${FNAME}" --pname ping "icmp and host $PEER_IP" > "${LNAME}" &
    PTCPDUMP_PID=$!
}

wait_for_capture() {
    # ptcpdump creates the pcapng file before attaching the hooks
    for _ in $(seq 1 20); do
        [ -s "${FNAME}" ] && break
        sleep 1
    done
    sleep 3
}

stop_ptcpdump() {
    kill "${PTCPDUMP_PID}" 2>/dev/null || true
    wait "${PTCPDUMP_PID}" 2>/dev/null || true
    PTCPDUMP_PID=""
}

test_ptcpdump() {
    start_ptcpdump
    wait_for_capture
    ip netns exec "$NS1" ping -c 2 -W 1 "$PEER_IP" >/dev/null 2>&1 || true
    sleep 2
    stop_ptcpdump

    cat "${LNAME}"

    grep -F " > $PEER_IP: ICMP echo request" "${LNAME}"        # egress
    grep -F "$PEER_IP > $LOCAL_IP: ICMP echo reply" "${LNAME}"  # ingress

    # both directions carry the ping process info
    grep -A3 -F " > $PEER_IP: ICMP echo request" "${LNAME}" | grep -E 'Process \(pid [0-9]+, cmd .*/ping'
    grep -A3 -F "$PEER_IP > $LOCAL_IP: ICMP echo reply" "${LNAME}" | grep -E 'Process \(pid [0-9]+, cmd .*/ping'

    # the attributed ingress packet resolves to the captured device as well
    grep -E "${DEV}1(@[0-9]+)? (In|Out) IP" "${LNAME}"
}

main() {
    trap cleanup EXIT INT TERM
    if [ "$(id -u)" -ne 0 ]; then
        echo "This script must be run as root. Please use sudo." >&2
        exit 1
    fi
    setup_veth
    test_ptcpdump
}

main
