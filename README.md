# orphankey


[![ci](https://github.com/xuange-hu/orphankey/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/orphankey/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/orphankey/releases/tag/v1)

**密钥标了 revoked,却仍被三个服务引用;另一把 active key 没有 owner。orphankey 把吊销与引用的对账做出来,让「已经注销」不再是一句口头承诺。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd orphankey
python -m pip install "orphankey @ git+https://github.com/xuange-hu/orphankey@v1"
python -m orphankey --keys config/keys.json
python -m orphankey --keys config/keys.json --format json
python -m orphankey --keys config/keys.json --fail-on critical
```

第一条命令输出：

```text
orphankey report
  scanned   : 4
  findings  : 4
  [critical] OK001 keys.json:1 revoked key still referenced
             evidence: key=old-deploy status=revoked refs=['api', 'batch']
  [high    ] OK004 keys.json:1 recent use after revocation
             evidence: key=old-deploy revoked but used 2d ago
  [high    ] OK002 keys.json:2 active key has no owner
             evidence: key=orphan-ci owners=[]
  [high    ] OK003 keys.json:2 stale unreferenced active key
             evidence: key=orphan-ci last_used=2026-06-01 idle=183d
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| OK001 | critical | a revoked key is still used by at least one service |
| OK002 | high | an active key has no accountable owner |
| OK003 | high | an active key has no references and has not been used recently |
| OK004 | high | a revoked key was used within seven days of the reference date |

## 设计要点

- Revocation is only real when every service reference is gone; a revoked key with references is a critical finding.
- The reference date is supplied by the input so the result is deterministic and auditable.
- Staleness and recent-after-revocation are separate rules because they require different remediation.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026 热点：CyberStrikeAI 事件暴露配置文件 secrets 是横移枢轴；CSA 建议立即 vault 并 rotate 配置文件密钥。rotary 管轮换计划,orphankey 查吊销残影与孤儿密钥。

## 许可

MIT — xuange-hu
