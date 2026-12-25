# Honeypot Network Traffic Dataset v2 (Public, Anonymized)

[![DOI](https://zenodo.org/badge/1511618179.svg)](https://doi.org/10.5281/zenodo.25640703)

A network flow dataset collected from a **real public-facing honeypot**, built for intrusion detection and cross-domain anomaly-detection research.

- **7 consecutive days**, **77,424 flows**
- **42 feature columns** (39 flow statistics + source/destination ports + protocol); **36 map directly to CICFlowMeter / CICIDS2017**
- **Both attack and benign traffic labeled** — labels derived from port ownership and access-log rules (not from any detection model)
- **Anonymized**: no real host IPs; `/16` prefix + host hash preserved, so experiments are reproducible but hosts cannot be reversed

**Dataset page (GitCode)**: https://ai.gitcode.com/2302_79683247/honeypot-traffic-dataset
**GitHub mirror**: https://github.com/Ph629-max/honeypot-traffic-dataset
**DOI (this version, v2.1.0)**: https://doi.org/10.5281/zenodo.25640703 | **All versions**: https://doi.org/10.5281/zenodo.25640702
**Chinese README**: [README.md](README.md)

> This dataset came out of a failure: a model trained on CICIDS2017 (test AUC 0.99) was deployed to this honeypot and dropped to **AUC 0.48**, with **0.00 recall** on malicious traffic. This dataset exists to find out why.

---

## Why it is useful

Public datasets such as CICIDS2017 have documented label errors and duplicate samples, and the distribution gap to a real environment cannot be measured. This dataset is not meant to be "bigger"; it is a **real-world control sample**:

| Property | Description |
|---|---|
| Real attacks | Scans and brute-force attempts hitting a public host, not synthetic campaigns |
| Traceable labels | Explicit rules (port + path + request features), no detection-model output, avoids circular labeling |
| Cross-validated | Bidirectional cross-domain experiments with CICIDS2017 (see `docs/`) |
| Known limitations | Every limitation is listed in `DATASHEET.md`, nothing hidden |

---

## Quick start

```python
import pandas as pd

df = pd.read_csv("data/flows-v2-anon.csv.gz")

print(len(df))                      # 77424
print(df.label.value_counts())      # 1: 73709, 0: 3715
print(df.attack_type.value_counts().head())
```

Just want to see the format first? `sample/flows-v2-sample-5000.csv.gz` (stratified, 4,871 rows).

> Do **not** train on the full file as-is: benign flows are only 4.8% (honeypot nature).
> Undersample attacks (e.g. 4:1) or use class weights, otherwise models collapse to "all attack".

---

## Repository layout

```
├── data/
│   └── flows-v2-anon.csv.gz          full anonymized data, 77,424 flows
├── sample/
│   └── flows-v2-sample-5000.csv.gz   stratified sample (4,871 rows)
├── scripts/
│   ├── pcap_flowmeter.py             pcap → flow features (same code as this dataset)
│   └── label_flows.py                flows → labels (rule implementation)
├── docs/
│   └── README.md                     cross-domain experiment protocol (Chinese)
├── DATASHEET.md                      fields, label rules, limitations (important, Chinese)
├── MODEL_CARD.md                     how to describe models trained on it (Chinese)
├── README.md / README_EN.md          Chinese / English documentation
└── LICENSE.md                        Apache-2.0
```

---

## Anonymization (read first)

| Field | Processing |
|---|---|
| `src_ip` | split into `src_prefix` (/16 prefix) + `src_hash` (first 12 hex chars of SHA-256) |
| `dst_ip` | replaced with the literal string `server` |
| ports, timing, statistics, labels | kept as-is |

**Impact**: you can aggregate by prefix or by host, but cannot recover real hosts.
For geo/ASN analysis, this release is not applicable.

---

## Known limitations (not hidden)

1. **Severe class imbalance**: attacks 95.2%, benign only 4.8% (inherent to honeypots).
2. **Benign source is narrow**: mostly probe visits to our own pages; lacks diverse real user behavior.
3. **Labels are rule-derived**, not manually annotated; systematic bias exists.
4. **Attacks are mostly scans and brute force**; no long-lived APT-style samples.
5. **Single-host collection**, limited scale; no high-load stress test.
6. **v2 is one-way capture**: downlink features (`total_len_bwd`, etc.) are all 0. Fixed in v3 (not public).

Item 6 matters most: train on v2 and deploy to a bidirectional capture environment and you will hit the pitfall described in `DATASHEET.md` section 5.

---

## Citation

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

> Cite the version DOI above for this specific release, or the concept DOI `10.5281/zenodo.25640702` for the dataset across all versions.

---

## License

**Apache License 2.0** (data and code under the same license).
Free to copy, modify, distribute and use commercially, provided the copyright notice is kept.

For academic use, please cite this repository so others can trace and verify results.

---

## Collection environment (brief)

```
One public cloud host (2 vCPU / 4 GB), 16 common-service honeypot ports
tcpdump on four captures (honeypot ports / SSH / full / cleaned control)
Flow aggregation: 5-tuple, 120 s idle timeout (same as CICFlowMeter)
Timezone: UTC
```

Detailed configuration is not published, to avoid interfering with ongoing collection.
