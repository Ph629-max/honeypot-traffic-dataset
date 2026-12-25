# 蜜罐网络流量数据集 v2（公开脱敏版）

[![DOI](https://zenodo.org/badge/1511618179.svg)](https://doi.org/10.5281/zenodo.25640703)

一个从**真实公网蜜罐**采集的网络流量数据集，用于入侵检测 / 异常流量检测的跨域泛化研究。

- **7 天连续采集**，77,424 条流
- **42 个特征列**（39 个流统计特征 + 源/目的端口 + 协议），其中 36 维可与 CICFlowMeter / CICIDS2017 直接对应
- **攻击 + 正常双侧标注**，标签按端口归属与访问日志规则判定
- **已完成脱敏**：无真实主机 IP，保留 /16 网段与主机哈希，可复现但不能反查

**数据集地址（GitCode）**：https://ai.gitcode.com/2302_79683247/honeypot-traffic-dataset
**GitHub 镜像**：https://github.com/Ph629-max/honeypot-traffic-dataset
**DOI（本版本 v2.1.0）**：https://doi.org/10.5281/zenodo.25640703 ｜ **全部版本**：https://doi.org/10.5281/zenodo.25640702
**English README**：[README_EN.md](README_EN.md)

> 这个数据集源于一个失败：用 CICIDS2017 训练的模型（AUC 0.99）部署到这台蜜罐上，
> AUC 掉到 **0.48**，恶意流量召回率 **0.00**。为了查清原因，才有了这份数据。

---

## 为什么值得用

公开数据集（CICIDS2017 等）已被指出存在标注错误与样本重复，且与真实环境的分布差异无法度量。
这份数据集的定位不是"更大更好"，而是**真实环境下的对照样本**：

| 特性 | 说明 |
|---|---|
| 真实攻击 | 不是构造的，是公网上真的有人来扫、来爆破 |
| 标签可追溯 | 规则明确（端口 + 路径 + 请求特征），不含检测模型输出，避免循环论证 |
| 可交叉验证 | 与 CICIDS2017 做双向跨域实验（见 `docs/`） |
| 已知局限 | 每条都写在 DATASHEET 里，不回避 |

---

## 快速开始

```python
import pandas as pd

df = pd.read_csv("data/flows-v2-anon.csv.gz")

print(len(df))                      # 77424
print(df.label.value_counts())      # 1: 73709, 0: 3715
print(df.attack_type.value_counts().head())
```

只想先看看数据长什么样：`sample/flows-v2-sample-5000.csv.gz`（分层抽样 4,871 行）。

---

## 文件说明

```
├── data/
│   └── flows-v2-anon.csv.gz          脱敏全量，77,424 条
├── sample/
│   └── flows-v2-sample-5000.csv.gz   分层抽样样本
├── scripts/
│   ├── pcap_flowmeter.py             pcap → 流特征（与本数据集同源）
│   └── label_flows.py                流 → 标签（规则实现）
├── DATASHEET.md                      字段、标签规则、已知局限（重要）
├── MODEL_CARD.md                     若用它训练模型，建议这样描述
├── docs/
│   └── README.md                     跨域实验协议与复现说明
├── README.md / README_EN.md          中 / 英文说明
└── LICENSE.md                        许可（Apache-2.0）
```

---

## 脱敏说明（请先读）

上传前已做以下处理，原版不公开：

| 字段 | 处理方式 |
|---|---|
| `src_ip` | 拆为 `src_prefix`（/16 网段）+ `src_hash`（SHA-256 前 12 位） |
| `dst_ip` | 统一替换为 `server` |
| 端口、时序、统计特征、标签 | **原样保留** |

**影响**：可以按网段或按主机做聚合，但无法还原真实主机。
如果你需要原始 IP 做地理分析，这个版本不适用。

---

## 已知局限（不藏）

1. **类别严重不平衡**：攻击占 95.2%，正常仅 4.8%（蜜罐的天然属性）
2. **良性样本来源单一**：主要来自自建探针的 Web 访问，缺少多样化正常业务
3. **标签由规则导出**，非人工逐条标注，存在系统性偏差
4. **攻击以扫描与爆破为主**，缺少 APT 类长周期样本
5. **单机单点采集**，规模有限，未做高压压测
6. **v2 是单向采集**：下行特征（`total_len_bwd` 等）恒为 0。这一点在 v3 中已修正，但 v3 不公开

第 6 条尤其重要——如果你用它训练模型再部署到双向采集的环境，会踩到我踩过的坑。
详见 `DATASHEET.md` 第五节。

---

## 引用

```bibtex
@misc{chen2026honeypotv2,
  title  = {Honeypot Network Traffic Dataset v2 (Anonymized)},
  author = {Chen, Zuoyuan},
  year   = {2026},
  note   = {7 days, 77,424 flows, collected from a public honeypot},
  doi    = {10.5281/zenodo.25640703},
  url    = {https://ai.gitcode.com/2302_79683247/honeypot-traffic-dataset}
}
```

> 引用某个具体版本请用上面的版本 DOI；引用本数据集（不区分版本）请用概念 DOI `10.5281/zenodo.25640702`。

---

## 许可

**Apache License 2.0**（数据与代码同一许可）。
可自由复制、修改、分发、商用，保留版权声明即可。

学术使用请引用本仓库，便于他人追溯与验证。

---

## 采集环境（简述）

```
一台公网轻量云（2C4G），部署 16 个常见服务的蜜罐
tcpdump 四线抓包（蜜罐端口 / SSH / 全量 / 去噪对照）
流聚合：五元组，120 秒空闲超时（与 CICFlowMeter 一致）
时区：UTC
```

具体配置不公开，避免影响仍在进行的采集。
