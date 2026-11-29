#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pcap 流特征提取（纯标准库，无第三方依赖）

输出 CICFlowMeter 风格的列，方便和 CICIDS 对齐：
    flow_id, src_ip, src_port, dst_ip, dst_port, protocol,
    ts_start, ts_end, duration_us,
    total_fwd_packets, total_bwd_packets,
    total_len_fwd, total_len_bwd,
    fwd_len_max/min/mean/std, bwd_len_max/min/mean/std,
    pkt_len_max/min/mean/std,
    flow_bytes_s, flow_packets_s, avg_pkt_size, down_up_ratio,
    flow_iat_mean/std/max/min, fwd_iat_mean/std/max/min, bwd_iat_mean/std/max/min,
    fin/syn/rst/psh/ack/urg_flag_count,
    fwd_header_len, bwd_header_len

用法：
    python pcap_flowmeter.py -o flows.csv a.pcap b.pcap.gz ...
    python pcap_flowmeter.py -o flows.csv --glob '/data/pcap/*.pcap*'
"""
import argparse
import glob
import gzip
import math
import os
import struct
import sys

# ------------------------------------------------------------------ pcap 读取
PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1000000),   # little endian, usec
    b"\xa1\xb2\xc3\xd4": (">", 1000000),   # big endian, usec
    b"\x4d\x3c\xb2\xa1": ("<", 1000000000),  # little endian, nsec
    b"\xa1\xb2\x3c\x4d": (">", 1000000000),  # big endian, nsec
}


def open_pcap(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rb")
    return open(path, "rb")


def iter_packets(path):
    """逐包 yield (ts_float, linktype, raw_bytes)。"""
    with open_pcap(path) as fh:
        head = fh.read(24)
        if len(head) < 24:
            return
        magic = head[:4]
        if magic not in PCAP_MAGIC:
            sys.stderr.write("跳过（不是经典 pcap 或已损坏）: %s\n" % path)
            return
        endian, frac = PCAP_MAGIC[magic]
        linktype = struct.unpack(endian + "I", head[20:24])[0]
        while True:
            rec = fh.read(16)
            if len(rec) < 16:
                return
            ts_sec, ts_frac, incl, _orig = struct.unpack(endian + "IIII", rec)
            data = fh.read(incl)
            if len(data) < incl:
                return
            yield ts_sec + ts_frac / float(frac), linktype, data


# ------------------------------------------------------------------ 协议解析
def parse_eth(data):
    """返回 (ethertype, payload)。处理 802.1Q。"""
    if len(data) < 14:
        return None, None
    ethertype = struct.unpack(">H", data[12:14])[0]
    off = 14
    if ethertype == 0x8100 and len(data) >= 18:      # VLAN
        ethertype = struct.unpack(">H", data[16:18])[0]
        off = 18
    return ethertype, data[off:]


def parse_ipv4(data):
    if len(data) < 20:
        return None
    ver_ihl = data[0]
    if ver_ihl >> 4 != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    total_len = struct.unpack(">H", data[2:4])[0]
    proto = data[9]
    src = ".".join(str(b) for b in data[12:16])
    dst = ".".join(str(b) for b in data[16:20])
    return {"proto": proto, "src": src, "dst": dst,
            "payload": data[ihl:total_len] if total_len >= ihl else data[ihl:],
            "header_len": ihl}


def parse_tcp(data):
    if len(data) < 20:
        return None
    sport, dport = struct.unpack(">HH", data[:4])
    offset = (data[12] >> 4) * 4
    flags = data[13]
    return {"sport": sport, "dport": dport, "offset": offset or 20,
            "flags": flags, "payload_len": max(0, len(data) - (offset or 20))}


def parse_udp(data):
    if len(data) < 8:
        return None
    sport, dport = struct.unpack(">HH", data[:4])
    return {"sport": sport, "dport": dport, "payload_len": max(0, len(data) - 8)}


# ------------------------------------------------------------------ 流聚合
class Flow(object):
    __slots__ = ("src", "sport", "dst", "dport", "proto", "ts_start", "ts_end",
                 "fwd_ts", "bwd_ts", "fwd_len", "bwd_len", "flags")

    def __init__(self, src, sport, dst, dport, proto, ts):
        self.src, self.sport, self.dst, self.dport, self.proto = src, sport, dst, dport, proto
        self.ts_start = ts
        self.ts_end = ts
        self.fwd_ts = [ts]
        self.bwd_ts = []
        self.fwd_len = []
        self.bwd_len = []
        self.flags = 0

    def add(self, ts, is_fwd, plen, flags=0):
        self.ts_end = max(self.ts_end, ts)
        self.flags |= flags
        if is_fwd:
            self.fwd_ts.append(ts)
            self.fwd_len.append(plen)
        else:
            self.bwd_ts.append(ts)
            self.bwd_len.append(plen)


def stats(vals):
    n = len(vals)
    if n == 0:
        return 0.0, 0.0, 0.0, 0.0
    mn, mx = min(vals), max(vals)
    mean = sum(vals) / float(n)
    var = sum((v - mean) ** 2 for v in vals) / float(n)
    return mn, mx, mean, math.sqrt(var)


def iat(ts):
    if len(ts) < 2:
        return 0.0, 0.0, 0.0, 0.0
    d = [ (ts[i + 1] - ts[i]) * 1e6 for i in range(len(ts) - 1) ]
    mn, mx, mean, std = stats(d)
    return mean, std, mx, mn


def flow_features(f, key):
    dur_us = max(1.0, (f.ts_end - f.ts_start) * 1e6)
    tot_bytes = sum(f.fwd_len) + sum(f.bwd_len)
    tot_pkts = len(f.fwd_len) + len(f.bwd_len)
    fl_min, fl_max, fl_mean, fl_std = stats(f.fwd_len + f.bwd_len)
    fw_min, fw_max, fw_mean, fw_std = stats(f.fwd_len)
    bw_min, bw_max, bw_mean, bw_std = stats(f.bwd_len)
    ia_mean, ia_std, ia_max, ia_min = iat(f.fwd_ts + f.bwd_ts)
    fi_mean, fi_std, fi_max, fi_min = iat(f.fwd_ts)
    bi_mean, bi_std, bi_max, bi_min = iat(f.bwd_ts)
    dur_s = dur_us / 1e6
    return {
        "flow_id": key,
        "src_ip": f.src, "src_port": f.sport,
        "dst_ip": f.dst, "dst_port": f.dport,
        "protocol": {6: "tcp", 17: "udp", 1: "icmp"}.get(f.proto, str(f.proto)),
        "ts_start": round(f.ts_start, 6), "ts_end": round(f.ts_end, 6),
        "duration_us": round(dur_us, 1),
        "total_fwd_packets": len(f.fwd_len),
        "total_bwd_packets": len(f.bwd_len),
        "total_len_fwd": sum(f.fwd_len),
        "total_len_bwd": sum(f.bwd_len),
        "fwd_len_max": fw_max, "fwd_len_min": fw_min,
        "fwd_len_mean": round(fw_mean, 3), "fwd_len_std": round(fw_std, 3),
        "bwd_len_max": bw_max, "bwd_len_min": bw_min,
        "bwd_len_mean": round(bw_mean, 3), "bwd_len_std": round(bw_std, 3),
        "pkt_len_max": fl_max, "pkt_len_min": fl_min,
        "pkt_len_mean": round(fl_mean, 3), "pkt_len_std": round(fl_std, 3),
        "flow_bytes_s": round(tot_bytes / dur_s, 3),
        "flow_packets_s": round(tot_pkts / dur_s, 3),
        "avg_pkt_size": round(tot_bytes / tot_pkts, 3) if tot_pkts else 0.0,
        "down_up_ratio": round(len(f.bwd_len) / float(len(f.fwd_len)), 3) if f.fwd_len else 0.0,
        "flow_iat_mean": round(ia_mean, 3), "flow_iat_std": round(ia_std, 3),
        "flow_iat_max": round(ia_max, 3), "flow_iat_min": round(ia_min, 3),
        "fwd_iat_mean": round(fi_mean, 3), "fwd_iat_std": round(fi_std, 3),
        "fwd_iat_max": round(fi_max, 3), "fwd_iat_min": round(fi_min, 3),
        "bwd_iat_mean": round(bi_mean, 3), "bwd_iat_std": round(bi_std, 3),
        "bwd_iat_max": round(bi_max, 3), "bwd_iat_min": round(bi_min, 3),
        "fin_flag_count": 1 if f.flags & 0x01 else 0,
        "syn_flag_count": 1 if f.flags & 0x02 else 0,
        "rst_flag_count": 1 if f.flags & 0x04 else 0,
        "psh_flag_count": 1 if f.flags & 0x08 else 0,
        "ack_flag_count": 1 if f.flags & 0x10 else 0,
        "urg_flag_count": 1 if f.flags & 0x20 else 0,
    }


FLOW_TIMEOUT = 120.0   # 秒；与 CICFlowMeter 默认一致


def process_file(path, flows, max_packets=None):
    """把 pcap 里的包并入 flows 字典（跨文件保留，按 5 元组合并）。"""
    n = 0
    for ts, linktype, data in iter_packets(path):
        n += 1
        if max_packets and n > max_packets:
            break
        if linktype != 1:            # 只处理 Ethernet
            continue
        ethertype, payload = parse_eth(data)
        if ethertype != 0x0800:
            continue
        ip = parse_ipv4(payload)
        if not ip:
            continue
        proto = ip["proto"]
        if proto == 6:
            l4 = parse_tcp(ip["payload"])
        elif proto == 17:
            l4 = parse_udp(ip["payload"])
        else:
            continue
        if not l4:
            continue
        src, dst = ip["src"], ip["dst"]
        sport, dport = l4["sport"], l4["dport"]
        # 双向归一化：字典键用排序后的端点，方向靠首包判断
        a, b = (src, sport), (dst, dport)
        key = (a, b) if a <= b else (b, a)
        f = flows.get(key)
        if f is None:
            f = Flow(src, sport, dst, dport, proto, ts)
            flows[key] = f
            is_fwd = True
        else:
            is_fwd = (src, sport) == (f.src, f.sport)
        f.add(ts, is_fwd, l4.get("payload_len", 0), l4.get("flags", 0))
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcaps", nargs="*")
    ap.add_argument("--glob", dest="pattern")
    ap.add_argument("-o", "--out", required=True)
    ap.add_argument("--max-packets-per-file", type=int, default=0)
    args = ap.parse_args()

    files = list(args.pcaps)
    if args.pattern:
        files += sorted(glob.glob(args.pattern))
    files = [f for f in files if os.path.exists(f)]
    if not files:
        sys.stderr.write("没有可读的 pcap\n")
        return 2

    flows = {}
    for path in files:
        n = process_file(path, flows, args.max_packets_per_file or None)
        sys.stderr.write("  %-50s %7d 包\n" % (os.path.basename(path)[:50], n))

    # 用 key 生成稳定 id
    rows = []
    for i, (key, f) in enumerate(flows.items()):
        rows.append(flow_features(f, "f%05d" % i))

    import csv
    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    sys.stderr.write("\n已输出 %d 条流 -> %s\n" % (len(rows), args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
