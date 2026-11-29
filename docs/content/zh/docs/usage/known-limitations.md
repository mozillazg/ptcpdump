---
title: "设备支持与已知限制"
weight: 30
---

ptcpdump 会挂载不同的内核钩子，并从同一份数据还原报文元数据，因此部分设备/协议组合的行为有所差异。本文汇总支持情况与已知限制。

## 没有链路层头的设备（L3-only）

`tun`、WireGuard、`sit`、`ipip`、`gre`、`ip6tnl`、`xfrm` 等设备没有以太网头，数据从 IP 头开始。ptcpdump 会自动识别这些设备，并：

- 直接解析 IP/TCP/UDP 头，因此进程归属（包括通过反向 flow 匹配的 ingress 报文）与以太网设备一致；
- 写 PcapNG 时补一个合成的以太网头，保证文件仍可用 tcpdump / Wireshark 读取。

链路头既不是类以太网、也不是完全没有的设备（CAN、802.15.4、radiotap 等）暂不支持。

## VLAN 与 QinQ

Linux 内核会在 `tc`/AF_PACKET 钩子之前剥掉外层 VLAN tag（ingress 的 `skb_vlan_untag()`、egress 的 `validate_xmit_vlan()`），因此普通的 `tcp`/`host` 过滤器匹配不到仍留在报文数据里的 VLAN 帧（QinQ 的内层 tag、AF_PACKET egress tap 等）。过滤器里需要写 `vlan`：

```bash
sudo ptcpdump -i eth0 'vlan and tcp and host 10.0.0.2'
```

ptcpdump 最多解析两层 802.1Q / 802.1ad tag。只能为 L2 编译的过滤器（例如包含 `vlan` 的表达式）只会应用到 L2 程序；L3-only 程序变体会使用拒绝全部的过滤器，而不是让整个加载失败。

## ICMP 进程归属

ICMP 没有端口，echo id 由应用选择，所以常规的 flow map 无法在 ingress 匹配 echo reply。ptcpdump 会按 `(本端地址, echo id)` 记住 egress 的 echo request，再用它给 reply 归属进程。

| 后端            | ingress echo reply 的进程信息 |
|-----------------|-------------------------------|
| `tc` / `tcx`    | ✅                            |
| `cgroup-skb`    | ✅（socket cookie）           |
| `tp-btf`        | ✅                            |
| `socket-filter` | ❌                            |

`socket-filter` 后端的 egress 抓包走 `dev_queue_xmit_nit()`，克隆出的 skb 没有 socket 上下文，无法把 echo id 关联到进程。legacy（< 5.2 内核）BPF 构建也会跳过该特性。其他 ICMP 类型（错误报文、重定向等）无法在 ingress 归属进程。

## 没有进程信息的报文

有些报文本身没有关联进程：转发流量、抓包主机内核生成的报文（例如 ICMP unreachable），或者在 socket 侧钩子看到该 socket 之前抓到的报文。

它们会显示为不带 `Process` 元数据；使用 `--pname` / `--pid` 时，因为这些过滤在 eBPF 程序里执行，这些报文会被丢弃。

这类报文没有 netns 信息，ptcpdump 会在**实际 attach 的设备**里按 ifindex 解析网卡名，因此另一个 netns 里 ifindex 相同的设备不会串到输出里。
