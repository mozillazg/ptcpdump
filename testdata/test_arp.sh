#!/usr/bin/env bash

set -ex

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/wait_capture.sh"

CMD="$1"
FILE_PREFIX="/tmp/ptcpdump"
FNAME="${FILE_PREFIX}_arp.pcapng"
LNAME="${FILE_PREFIX}_arp.log"
RNAME="${FILE_PREFIX}_arp.read.txt"


function test_ptcpdump() {
  which arping || (apt update || true && apt install -y iputils-arping)
  timeout 30s ${CMD} -c 2 -i any -v --print -w "${FNAME}" \
	  'arp host 1.1.1.1' 2>&1 | tee "${LNAME}" &
  wait_capture_ready "${LNAME}"
  arping -w 10 -c 2 1.1.1.1 &>/dev/null || true
  wait

  cat "${LNAME}"
  cat "${LNAME}" | grep -F 'ARP, Request who-has 1.1.1.1'
}

function test_tcpdump_read() {
  which tcpdump || (apt update || true && apt install -y tcpdump)
  tcpdump -nr "${FNAME}"
  tcpdump -nr "${FNAME}" | grep -F 'ARP, Request who-has 1.1.1.1'

}

function main() {
    test_ptcpdump
    test_tcpdump_read
}

main
