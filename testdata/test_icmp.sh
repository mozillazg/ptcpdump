#!/usr/bin/env bash

set -ex

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/wait_capture.sh"

CMD="$1"
FILE_PREFIX="/tmp/ptcpdump"
FNAME="${FILE_PREFIX}_icmp.pcapng"
LNAME="${FILE_PREFIX}_icmp.log"
RNAME="${FILE_PREFIX}_icmp.read.txt"


function test_ptcpdump() {
  timeout 30s ${CMD} -c 2 -i any --print -v -w "${FNAME}" \
	  'icmp and host 1.1.1.1' 2>&1 | tee "${LNAME}" &
  wait_capture_ready "${LNAME}"
  ping -w 10 -c 2 1.1.1.1 &>/dev/null || true
  wait

  cat "${LNAME}"
  cat "${LNAME}" | grep -F '> 1.1.1.1: ICMP echo request'
  cat "${LNAME}" | grep -F 'cmd /usr/bin/ping, args ping -w 10 -c 2 1.1.1.1'

}

function test_tcpdump_read() {
  which tcpdump || (apt update || true && apt install -y tcpdump)
  tcpdump -nr "${FNAME}"
  tcpdump -nr "${FNAME}" | grep -F '> 1.1.1.1: ICMP echo request'

}

function main() {
    test_ptcpdump
    test_tcpdump_read
}

main
