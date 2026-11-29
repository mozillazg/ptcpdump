#!/usr/bin/env bash

set -ex

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/wait_capture.sh"

CMD="$1"
FILE_PREFIX="/tmp/ptcpdump"
FNAME="${FILE_PREFIX}_filter_by_pid.pcapng"
LNAME="${FILE_PREFIX}_filter_by_pid.log"
RNAME="${FILE_PREFIX}_filter_by_pid.read.txt"


function test_ptcpdump() {
  timeout 30s ${CMD} -c 6 ${PTCPDUMP_EXTRA_ARGS} --pid $$ -f -v -i any --print -w "${FNAME}" 2>&1 | tee "${LNAME}" &
  wait_capture_ready "${LNAME}"
  curl -m 10 1.1.1.1 &>/dev/null || true
  wait

  cat "${LNAME}"
  cat "${LNAME}" | grep '/usr/bin/curl'
  cat "${LNAME}" | grep -F ' > 1.1.1.1.80: Flags [S],'        # SYN
  cat "${LNAME}" | grep -F ' > 1.1.1.1.80: Flags [.],'        # ACK
}

function test_tcpdump_read() {
  which tcpdump || (apt update || true && apt install -y tcpdump)
  tcpdump -nr "${FNAME}"
  tcpdump -nr "${FNAME}" | grep -F ' > 1.1.1.1.80: Flags [S],'       # SYN
  tcpdump -nr "${FNAME}" | grep -F ' > 1.1.1.1.80: Flags [.],'       # ACK
}

function test_ptcpdump_read() {
    EXPECT_NAME="${LNAME}.read.expect"
    cat "${LNAME}" > "${EXPECT_NAME}"
    timeout 30s ${CMD} -v -r "${FNAME}" > "${RNAME}"
    cat "${RNAME}" | grep '/usr/bin/curl'
    cat "${RNAME}" | grep -F ' > 1.1.1.1.80: Flags [S],'        # SYN
    cat "${RNAME}" | grep -F ' > 1.1.1.1.80: Flags [.],'        # ACK
}


function main() {
    test_ptcpdump
    test_tcpdump_read
    test_ptcpdump_read
}

main
