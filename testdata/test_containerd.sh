#!/usr/bin/env bash

set -ex

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/wait_capture.sh"

CMD="$1"
FILE_PREFIX="/tmp/ptcpdump"
FNAME="${FILE_PREFIX}_containerd.pcapng"
LNAME="${FILE_PREFIX}_containerd.log"
RNAME="${FILE_PREFIX}_containerd.read.txt"


function test_ptcpdump() {
  nerdctl pull busybox:1
  nerdctl pull alpine:3.18

  timeout 120s ${CMD} -i any ${PTCPDUMP_EXTRA_ARGS} --print -w "${FNAME}" --oneline -v \
    'host 1.1.1.1 and port 80' -w "${FNAME}" 2>&1 | tee "${LNAME}" &
  wait_capture_ready "${LNAME}"

  cid1=$(nerdctl run -d busybox:1 sh -c 'sleep 10; wget -T 10 1.1.1.1')
  export cid1
  echo $cid1

  cid2=$(nerdctl run -d alpine:3.18 sh -c 'sleep 10; wget -T 5 1.1.1.1')
  export cid2
  echo $cid2

  sleep 25

  cat "${LNAME}"
  cat "${LNAME}" | grep "> 1.1.1.1.80: Flags .*, args wget -T 10 1.1.1.1.* $cid1"
  cat "${LNAME}" | grep "> 1.1.1.1.80: Flags .*, args wget -T 5 1.1.1.1.* $cid2"
}

function test_ptcpdump_read() {
    EXPECT_NAME="${LNAME}.read.expect"
    cat "${LNAME}" > "${EXPECT_NAME}"
    timeout 30s ${CMD} --oneline -v -r "${FNAME}" > "${RNAME}"
    cat "${RNAME}" | grep "> 1.1.1.1.80: Flags .*, args wget -T 10 1.1.1.1.* $cid1"
    cat "${RNAME}" | grep "> 1.1.1.1.80: Flags .*, args wget -T 5 1.1.1.1.* $cid2"
}


function main() {
    test_ptcpdump
    test_ptcpdump_read
}

main
