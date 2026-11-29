---
title: "Device Support and Known Limitations"
weight: 30
---

ptcpdump attaches to several different kernel hooks and reconstructs the packet
metadata from the same data, so a few device and protocol combinations behave
differently. This page summarizes what is supported and what is not.

## Devices without a link-layer header (L3-only)

Devices such as `tun`, WireGuard, `sit`, `ipip`, `gre`, `ip6tnl` and `xfrm` have
no Ethernet header: the packet data starts at the IP header. ptcpdump detects
them automatically and:

- parses the IP/TCP/UDP headers directly, so process attribution (including for
  ingress packets, via reverse flow matching) works like on Ethernet devices;
- writes the packets to PcapNG with a synthetic Ethernet header, so the files
  stay readable by tcpdump and Wireshark.

Devices whose link header is neither Ethernet-like nor absent (CAN, 802.15.4,
radiotap, ...) are not supported yet.

## VLAN and QinQ

The Linux kernel pops the outer VLAN tag before the `tc`/AF_PACKET hooks
(`skb_vlan_untag()` on ingress, `validate_xmit_vlan()` on egress), so a plain
`tcp`/`host` filter never matches VLAN-tagged frames that are still in the
packet data (the inner tag of a QinQ frame, AF_PACKET egress taps, ...). Write
the filter with `vlan`:

```bash
sudo ptcpdump -i eth0 'vlan and tcp and host 10.0.0.2'
```

ptcpdump parses up to two 802.1Q / 802.1ad tags. A filter that can only be
compiled for L2 devices (e.g. one containing `vlan`) is applied to the L2
programs only; the L3-only program variants get a reject-all program instead of
failing the whole load.

## ICMP process attribution

ICMP has no ports and the echo id is chosen by the application, so the regular
flow map cannot match an ICMP echo reply on ingress. ptcpdump remembers the
egress echo request by `(local address, echo id)` and uses it to attribute the
reply.

| backend         | ingress echo reply process info |
|-----------------|---------------------------------|
| `tc` / `tcx`    | ✅                              |
| `cgroup-skb`    | ✅ (socket cookie)              |
| `tp-btf`        | ✅                              |
| `socket-filter` | ❌                              |

The `socket-filter` backend captures egress packets through
`dev_queue_xmit_nit()`, whose cloned skb has no socket context, so the echo id
can never be associated with the ping process there. The feature is also
skipped in the legacy (< 5.2 kernel) BPF build. Other ICMP types (errors,
redirects, ...) cannot be attributed on ingress.

## Packets without process info

Some packets have no associated process: forwarded traffic, packets generated
by the kernel on the capturing host (e.g. an ICMP unreachable), or packets
captured before the socket-side hooks have seen the socket.

They are shown without `Process` metadata and are dropped when `--pname` or
`--pid` is used, because those filters run in the eBPF programs.

When such a packet is captured on a device that shares its ifindex with a
device in another network namespace, the interface name in the output may point
at the wrong namespace; this only happens for packets without process info.
