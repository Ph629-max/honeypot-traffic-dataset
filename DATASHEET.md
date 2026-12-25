# 蜜罐流量数据集 v2 · 20261104 ~ 20261110

> **本仓库为公开脱敏版。** 与内部原版相比有三处差异：
>
> | 字段 | 原版 | 本仓库 |
> |---|---|---|
> | src_ip | 真实源 IP | 拆为 src_prefix（/16 网段）+ src_hash（SHA-256 前 12 位） |
> | dst_ip | 真实服务器地址 | 统一为字符串 server |
> | 其余字段 | — | 完全一致 |
>
> 因此：可复现本文所有实验，但无法还原真实主机；需要地理/ASN 分析时本版本不适用。


共 7 天，77424 条流（攻击 73709 / 正常 3715，正常占 4.8%）。

## 一、文件说明

| 路径 | 内容 | 用途 |
|---|---|---|
| data/flows-v2-anon.csv.gz | 7 天全量脱敏数据，77,424 行，保留真实类别分布（攻击 95.2% / 正常 4.8%） | **评估**（测泛化能力）；训练前须自行欠采样或加权 |
| sample/flows-v2-sample-5000.csv.gz | 分层抽样 4,871 行 | 快速查看格式与试跑 |

**请勿直接拿全量数据训练**：正常样本仅占 4.8%，不处理会让模型退化为“全判攻击”。
训练时按 `label` 做欠采样（例如攻击:正常 = 4:1）或使用 `class_weight="balanced"`。

## 二、采集
- 位置：阿里云香港 2C4G 公网蜜罐
- 采集：tcpdump 四线（16 个蜜罐端口 / SSH 22 / 全量 / 去噪对照）
- 流聚合：5 元组双向，120 秒空闲超时（与 CICFlowMeter 一致）
- 时区：UTC

## 三、标签定义
不来自检测模型，按以下规则判定：
1. 目的端口属于 16 个蜜罐端口 → attack
2. 目的端口 22 → attack/ssh-brute
3. 80/443 且能匹配 Nginx 请求：路径命中攻击特征 → attack/web-attack；
   查询串含注入特征 → attack/sqli；仅访问正常页 → benign/web
4. 80/443 但无 HTTP 请求 → attack/port-scan
5. 其余外部流量 → benign/background

DNS、NTP、云监控、服务器自身出向、WireGuard 隧道流量已剔除。

## 四、去重规则
同一「源 IP + 攻击类型 + 小时」内的攻击流最多保留 20 条。
原因：同一扫描器一小时可产生上千条流，信息量与几十条相近；去重后类别比例更接近真实。
原始未去重数据可由采集机 pcap 重新导出。

## 五、字段与 CICIDS2017 的对应关系（重要）

本数据集共 42 个特征列（39 个流统计特征 + 源/目的端口 + 协议），其中 **36 维可与 CICFlowMeter / CICIDS2017 直接对应**（映射含 `dst_port`）。
若你的模型以 CICIDS2017 训练、需迁移到本数据集，按下表映射；未能对应的维度直接删除，不要填零。

| 本数据集列名 | CICFlowMeter 列名 |
|---|---|
| dst_port | Destination Port |
| total_fwd_packets | Total Fwd Packets |
| total_bwd_packets | Total Backward Packets |
| total_len_fwd | Total Length of Fwd Packets |
| total_len_bwd | Total Length of Bwd Packets |
| fwd_len_max / min / mean / std | Fwd Packet Length Max / Min / Mean / Std |
| bwd_len_max / min / mean / std | Bwd Packet Length Max / Min / Mean / Std |
| duration_us | Flow Duration |
| flow_bytes_s | Flow Bytes/s |
| flow_packets_s | Flow Packets/s |
| avg_pkt_size | Average Packet Size |
| down_up_ratio | Down/Up Ratio |
| pkt_len_max / min / mean / std | Max / Min / Packet Length Mean / Std |
| flow_iat_mean / std / max / min | Flow IAT Mean / Std / Max / Min |
| fwd_iat_mean / std | Fwd IAT Mean / Std |
| bwd_iat_mean / std | Bwd IAT Mean / Std |
| fin/syn/rst/psh/ack/urg_flag_count | FIN/SYN/RST/PSH/ACK/URG Flag Count |

**CICFlowMeter 中其余特征**（Bulk、Subflow、Active/Idle、Init_Win_bytes、act_data_pkt_fwd 等）
在本数据集中不存在，因为 Packetbeat 的流事件不提供这些统计。实践中建议直接删掉，
用零填充反而会引入噪声（实测线性模型会因此下降约 0.16）。

另有 3 个标签列：label（0/1）、attack_type（20+ 种）、traffic_source（live|probe|local）。

## 六、已知局限
1. 类别不平衡：正常流量占 4.8% 左右（蜜罐特性，非采集缺陷）
2. 正常样本部分来自自建探针，来源相对规整
3. 标签由规则导出，非人工逐条标注，存在系统性偏差
4. 攻击以扫描与暴力破解为主，缺少 APT 类长周期样本
5. 存在个别数十 MB 的长尾流，训练前建议做离群点检查

## 七、建议的使用方式
1. 用 full/ 做测试集，统计 AUC、PR-AUC 与 1% 误报率下的召回率
2. 用 balanced/ 训练或微调模型
3. 按天切分可做时间外推实验（前 5 天训练 / 后 2 天测试）
4. 报告结果时请注明标签来源为规则判定

## 使用建议

本数据集以 Apache 2.0 提供，可自由使用。以下为建议而非限制：

1. 学术使用请引用本仓库，便于他人复现与验证
2. 仅用于安全研究与防御目的
3. 若你的模型以 CICIDS2017 训练、需迁移到本数据集，请先读第五节（字段映射）与第六节末条
   （v2 为单向采集，下行特征恒为 0），否则会踩到训练/推理口径不一致的坑
