#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
流级真标签标注（不依赖检测器输出）

标签来源（按优先级）：
  1. 目的端口属于蜜罐端口           → attack / scan（只有攻击者会连这些端口）
  2. 目的端口 22 且来自外部          → attack / brute-force
  3. 目的端口 80/443，能在 nginx 日志里匹配到请求
       - 路径命中攻击特征             → attack / web-attack
       - 查询串含 SQL 注入特征        → attack / sqli
       - 只访问正常页面且 UA 正常      → benign / web
       - 访问本站不存在的路径，或使用工具型 UA → attack / web-probe
  4. 目的端口 80/443 但没有 HTTP 请求 → attack / scan（TCP 层探测）
  5. 源 IP 是本机                    → benign / infra（DNS/NTP/系统更新）
  6. 其余                            → benign / background

另标注 traffic_source，区分数据来源：
  live      真实攻击者
  probe     我们自己的正常探针（GitHub Actions / UptimeRobot）
  local     本机测试
  infra     服务器自身出向
  lab       自建受控应用（国密通信程序 gm-secure-chat，真人使用）

⚠️ lab 流量的定位（2026-11-20）：
  它是"真人操作自建加密 App"产生的流量，标签绝对干净（已知 100% 良性），
  但机制与真实背景流量完全不同，所以：
    ✅ 可作域外负样本 / 误报率测试集 / 跨域泛化的第三域
    ❌ 不可并入 normal 训练集 —— 一旦并入，"正常"类的中心会变成这个 App，
       真实背景流量反而被判异常，误报率数字失去意义
  默认保留并打 traffic_source=lab；要产出纯真实背景正样本时用 --drop-lab 剔除。

用法：
  python label_flows.py --flows flows.csv \
      --nginx /var/log/nginx/honeypot.access.log \
      --server-ip 172.27.173.120 --out labeled.csv

  # 只要真实背景流量（lab 全部剔除）
  python label_flows.py ... --drop-lab
"""
import argparse
import json
import csv
import io
import os
import re
from datetime import datetime, timezone

HONEYPOT_PORTS = {21, 23, 25, 110, 143, 445, 1433, 3306, 3389,
                  5432, 5900, 6379, 8443, 9000, 11211, 27017}
WEB_PORTS = {80, 443, 8080}

# 自建受控应用（国密通信程序 gm-secure-chat）的监听端口。
# 不加这条规则的话，这些流会落到兜底的 benign/background/live —— 和真实背景流量
# 混成一片，事后无法分离，等于把自造流量永久写进正常类。
LAB_PORTS_DEFAULT = {9443}
LAB_ATTACK_TYPE = "benign-smchat"

PORT_KIND = {
    21: "ftp-brute", 23: "telnet-brute", 25: "smtp-scan", 110: "pop3-brute",
    143: "imap-brute", 445: "smb-scan", 1433: "mssql-brute", 3306: "mysql-brute",
    3389: "rdp-scan", 5432: "postgres-brute", 5900: "vnc-scan", 6379: "redis-unauth",
    8443: "https-scan", 9000: "http-alt-scan", 11211: "memcached-scan",
    27017: "mongo-unauth", 22: "ssh-brute",
}

ATTACK_PATH_RE = re.compile(
    r"^/(\.env|\.git|\.svn|wp-|wordpress|phpmyadmin|phpMyAdmin|admin|manager|console|"
    r"actuator|solr|vendor|backup|config|db|dump|shell|HNAP1|cgi-bin|nacos|weboffice|"
    r"wcm|api/v1/query|login|upload|test|debug|phpinfo|composer\.json|package\.json|"
    r"xmlrpc\.php|server-status|\.well-known/pki-validation)", re.I)

SQLI_RE = re.compile(
    r"(\bunion\b.*\bselect\b|\bselect\b.*\bfrom\b|'\s*or\s*'?1'?\s*=\s*'?1|"
    r"\bor\b\s+1\s*=\s*1|sleep\s*\(|benchmark\s*\(|information_schema|"
    r"dbms_pipe|order\s+by\s+\d+|%27|--\s*$)", re.I)

NORMAL_PATH_RE = re.compile(
    r"^/(index\.html?)?$|^/(about|status|docs/?|robots\.txt|sitemap\.xml|favicon\.ico)$", re.I)

# 站点静态资源（2026-11-19 起 normal 站点有 css/js/png），访问它们属于正常页面浏览
STATIC_PATH_RE = re.compile(r"^/(static|assets|css|js|img|images)/", re.I)

# 我们自己探针的出口段（GitHub Actions 的 Azure 段 + 本机宽带）
# 2026-11-19：网段是猜的，会漏（实测 4.155.x / 3.42.x 都在名单外），
# 所以改以 UA 标记为主、网段只作兜底。
PROBE_MARKERS = ("StarSeaProbe",)
PROBE_PREFIXES = ("20.", "4.150.", "13.105.", "40.", "52.", "20.98.")

NGINX_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+)[^"]*" (?P<status>\d+) (?P<size>\S+) '
    r'"[^"]*" "(?P<ua>[^"]*)"')


def parse_nginx(path):
    """返回 {src_ip: [(epoch, method, path, status, ua), ...]}"""
    idx = {}
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = NGINX_RE.match(line)
            if not m:
                continue
            try:
                ts = datetime.strptime(m.group("ts"), "%d/%b/%Y:%H:%M:%S %z").timestamp()
            except ValueError:
                continue
            idx.setdefault(m.group("ip"), []).append(
                (ts, m.group("method"), m.group("path"), int(m.group("status")), m.group("ua")))
    for v in idx.values():
        v.sort()
    return idx


def classify_web(src_ip, t0, t1, nginx):
    """在 [t0-2, t1+3] 时间窗内找该源的 HTTP 请求，判定类别。"""
    entries = nginx.get(src_ip)
    if not entries:
        return None
    hits = [e for e in entries if t0 - 2 <= e[0] <= t1 + 3]
    if not hits:
        return None

    # 2026-11-19：探针标记优先。
    # 我们自己的探针会故意打 404 甚至 POST /admin/login 来制造"失败请求"形态，
    # 按老逻辑会被判成 web-probe / web-attack —— 等于拿自家监控污染攻击样本。
    # 带标记的一律归 benign / monitor，并在 main 里把 traffic_source 定为 probe。
    for ts, method, path, status, ua in hits:
        if any(m in (ua or "") for m in PROBE_MARKERS):
            return ("benign", "monitor", True)

    for ts, method, path, status, ua in hits:
        if SQLI_RE.search(path):
            return ("attack", "sqli", False)
        if ATTACK_PATH_RE.search(path.split("?")[0]):
            return ("attack", "web-attack", False)
    is_probe_src = src_ip.startswith(PROBE_PREFIXES) or src_ip.startswith("115.231.49.")

    # "injected-probe" 是我方攻击注入的标记 UA
    normal_hit = False
    for ts, method, path, status, ua in hits:
        p = path.split("?")[0]
        if NORMAL_PATH_RE.match(p):
            normal_hit = True
            break
        # 静态资源（2026-11-19 起站点有 css/js/png）也算正常页面
        if STATIC_PATH_RE.match(p):
            normal_hit = True
            break

    # 访问了本站不存在的路径：正常访客不会去猜路径，命中说明是目录探测。我方探针除外。
    if not normal_hit:
        if is_probe_src:
            return ("benign", "web", False)
        return ("attack", "web-probe", False)

    # 路径正常，再看 User-Agent：浏览器 UA 一律含 Mozilla；
    # 空 UA 或 curl/python/go-http-client 一类工具 UA，视为自动化探测。
    if not is_probe_src:
        uas = [(e[4] or "").strip() for e in hits]
        if uas and all("mozilla" not in u.lower() for u in uas):
            return ("attack", "web-probe", False)

    return ("benign", "web", False)


INFRA_PORTS = {53, 123, 137, 138, 10050, 10051, 51820}   # DNS / NTP / NetBIOS / zabbix / WireGuard 隧道


def is_infra(src_ip, dst_ip, dport, server_ip):
    """基础设施流量：DNS、NTP、云监控、服务器自身出向。
    这类流量形态固定、与业务无关，混进正常类会稀释特征分布。"""
    if src_ip == server_ip:
        return True
    if dport in INFRA_PORTS:
        return True
    if dst_ip.startswith("100.100.") or src_ip.startswith("100.100."):
        return True
    return False


def traffic_source(src_ip, server_ip):
    if src_ip == server_ip:
        return "infra"
    if src_ip.startswith(PROBE_PREFIXES):
        return "probe"
    if src_ip.startswith("115.231.49."):
        return "local"
    return "live"


def load_lab_sessions(path):
    """读会话日志，返回真正完成过握手的客户端地址集合（IP:PORT）。

    9443 一旦对公网开放，扫描器会持续打上来；它们的流同样落在 9443 端口上，
    但从未完成 SM2 握手。只靠端口打标签会把这些扫描流标成"良性聊天流量"，
    属于标签与事实不符 —— 所以必须回查会话日志里的握手记录。
    返回 None 表示文件不可用，调用方应跳过校验并告警。
    """
    seen = set()
    if not path or not os.path.exists(path):
        return None
    try:
        with io.open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if ev.get("event") == "handshake" and ev.get("peer_addr"):
                    seen.add(ev["peer_addr"])
    except OSError:
        return None
    return seen


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--flows", required=True)
    ap.add_argument("--nginx", required=True)
    ap.add_argument("--server-ip", default="172.27.173.120")
    ap.add_argument("--out", required=True)
    ap.add_argument("--keep-infra", action="store_true",
                    help="保留 DNS/NTP/云监控等基础设施流量（默认剔除）")
    ap.add_argument("--lab-port", default="9443",
                    help="自建受控应用的监听端口，逗号分隔；默认 9443（国密通信程序）")
    ap.add_argument("--drop-lab", action="store_true",
                    help="直接剔除 lab 流量，用于产出纯真实背景正样本")
    ap.add_argument("--lab-sessions", default="/data/lab/log/sessions.jsonl",
                    help="gm-secure-chat 会话日志；只有在此日志里有握手记录的 flow 才算 lab 样本，"
                         "防止端口扫描被误标成 benign-smchat。文件不存在则跳过该校验")
    args = ap.parse_args()

    lab_ports = set()
    for tok in (args.lab_port or "").split(","):
        tok = tok.strip()
        if tok.isdigit():
            lab_ports.add(int(tok))

    lab_sessions = load_lab_sessions(args.lab_sessions)
    if lab_sessions is None:
        print("⚠️ 未找到会话日志 %s，跳过握手校验：端口扫描可能被误标为 %s"
              % (args.lab_sessions, LAB_ATTACK_TYPE))
    else:
        print("会话日志握手记录: %d 条（lab 流需匹配其中之一）" % len(lab_sessions))

    nginx = parse_nginx(args.nginx)
    n_req = sum(len(v) for v in nginx.values())

    rows, stat, dropped = [], {}, 0
    dropped_lab = 0
    lab_unverified = 0
    with open(args.flows, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            try:
                dport = int(float(r["dst_port"]))
                src = r["src_ip"]
                t0 = float(r["ts_start"])
                t1 = float(r["ts_end"])
            except (KeyError, ValueError):
                continue

            if not args.keep_infra and is_infra(src, r["dst_ip"], dport, args.server_ip):
                dropped += 1
                continue

            label, atype = 0, "background"
            marked_probe = False
            is_lab = dport in lab_ports
            if is_lab:
                # 自建受控应用的流：标签干净但机制不同，单独成源，不混进 background
                if args.drop_lab:
                    dropped_lab += 1
                    continue
                ep = "%s:%s" % (src, r.get("src_port", ""))
                if lab_sessions is None or ep in lab_sessions:
                    label, atype = 0, LAB_ATTACK_TYPE
                else:
                    # 端口对但没有握手记录 —— 多半是扫描器，不能当良性样本
                    label, atype = 0, "unknown"
                    lab_unverified += 1
            elif dport in HONEYPOT_PORTS:
                label, atype = 1, PORT_KIND.get(dport, "honeypot")
            elif dport == 22:
                label, atype = 1, "ssh-brute"
            elif dport in WEB_PORTS:
                got = classify_web(src, t0, t1, nginx)
                if got is None:
                    label, atype = 1, "port-scan"     # 连了 80/443 却没发 HTTP
                else:
                    kind, atype, marked_probe = got   # kind 是 "attack"/"benign"
                    label = 1 if kind == "attack" else 0
            elif src == args.server_ip:
                label, atype = 0, "infra"

            r["label"] = label
            r["attack_type"] = atype
            if is_lab:
                r["traffic_source"] = "lab"
            elif marked_probe:
                r["traffic_source"] = "probe"
            else:
                r["traffic_source"] = traffic_source(src, args.server_ip)
            rows.append(r)
            stat[(label, atype)] = stat.get((label, atype), 0) + 1

    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    print("nginx 请求数: %d，涉及源 IP %d 个" % (n_req, len(nginx)))
    if dropped:
        print("已剔除基础设施流量（DNS/NTP/云监控/本机出向）: %d 条" % dropped)
    n_lab = stat.get((0, LAB_ATTACK_TYPE), 0)
    if dropped_lab:
        print("已剔除 lab 流量（自建应用，%s）: %d 条" % (args.lab_port, dropped_lab))
    elif n_lab:
        print("lab 流量（自建应用 %s）: %d 条 —— 已标 traffic_source=lab，"
              "可作域外负样本，不可并入 normal 训练集" % (args.lab_port, n_lab))
    print("流记录: %d -> %s\n" % (len(rows), args.out))
    print("%-8s %-18s %8s" % ("label", "attack_type", "数量"))
    print("-" * 38)
    for (lab, typ), n in sorted(stat.items(), key=lambda kv: -kv[1]):
        print("%-8s %-18s %8d" % ("attack" if lab else "benign", typ, n))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
