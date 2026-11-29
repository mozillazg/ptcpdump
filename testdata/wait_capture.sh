#!/usr/bin/env bash

# wait_capture_ready waits until ptcpdump reports that the capture hooks are
# attached (the "capturing on" log line) before the test generates traffic.
#
# The e2e tests used to sleep for a fixed amount of time before generating
# traffic, which is flaky when ptcpdump's startup (BTF/BPF load, docker/k8s
# integration detection) is slower than that sleep.
#
# Usage:
#   source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/wait_capture.sh"
#   wait_capture_ready "${LNAME}" [timeout_seconds]

wait_capture_ready() {
    local log_file="$1"
    local timeout="${2:-30}"
    for _ in $(seq 1 "${timeout}"); do
        if grep -q "capturing on" "${log_file}" 2>/dev/null; then
            # the message is printed after AttachCaptureHooks(); give the
            # event consumers a moment to start reading
            sleep 1
            return 0
        fi
        sleep 1
    done
    echo "ptcpdump did not report 'capturing on' within ${timeout}s" >&2
    return 1
}
