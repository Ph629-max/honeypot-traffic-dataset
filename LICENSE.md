# 许可

本仓库（含数据与代码）采用 **Apache License 2.0**。

```
Copyright 2026 陈作源 (Chen Zuoyuan)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```

## 关于数据

数据（`data/`、`sample/`）同样以 Apache 2.0 提供——你可以自由复制、修改、分发、商用，
只要保留版权声明与许可声明。

**但请注意两点，这是使用建议而非许可限制：**

1. **学术使用请引用本仓库。** 数据集的价值在于可追溯，引用能让别人验证你的结论。
2. **仅用于安全研究与防御目的。** 数据中的攻击流量来自第三方扫描器，
   用它去攻击他人系统与本文的初衷相悖，也可能违法。

## 引用格式

```bibtex
@misc{chen2026honeypotv2,
  title  = {Honeypot Network Traffic Dataset v2},
  author = {Chen, Zuoyuan},
  year   = {2026},
  note   = {7 days, 77,424 flows, collected from a public honeypot, IP-anonymized},
  doi    = {10.5281/zenodo.25640703},
  url    = {https://ai.gitcode.com/2302_79683247/honeypot-traffic-dataset}
}
```

概念 DOI（全部版本）：`10.5281/zenodo.25640702`

## 免责声明

本数据集采集自作者自建的公网蜜罐，**仅用于安全研究**。

- 数据中的攻击流量来自第三方扫描器，不代表作者的任何立场
- 数据已完成脱敏，不含真实主机标识
- 使用者应自行承担因使用本数据集产生的全部责任
- 严禁将本数据集用于攻击他人系统
