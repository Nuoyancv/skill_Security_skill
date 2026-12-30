# 框架映射

给发现加对外标签时用。三份框架的编号和名称都已对照官方来源核对，核对日期 2026-12-25。**维度到框架的对应关系是本 Skill 的判断，不是 OWASP 或 MITRE 发布的官方对照表。**

含义一列是中文概括，正式引用请以原文为准。

## 来源

| 框架 | 版本 | 出处 | 核对情况 |
|---|---|---|---|
| OWASP Top 10 for Agentic Applications | 2026 | genai.owasp.org 资源页 `owasp-top-10-for-agentic-applications-for-2026` 的 PDF | 十个编号和名称已核对 |
| OWASP Top 10 for LLM Applications | 2026 | genai.owasp.org 资源页 `owasp-genai-llm-top-10-2026` 的 PDF | 十个编号和名称已核对 |
| MITRE ATLAS | 5.6.0 | github.com/mitre-atlas/atlas-data 的 `dist/ATLAS.yaml` | 用到的编号已核对；该文件头注明不再更新 |

## OWASP Top 10 for Agentic Applications 2026

| 编号 | 名称 | 含义 |
|---|---|---|
| ASI01 | Agent Goal Hijack | agent 分不清指令和相关内容，目标被输入劫持 |
| ASI02 | Tool Misuse and Exploitation | 工具被滥用或被利用 |
| ASI03 | Identity and Privilege Abuse | 身份和权限被滥用 |
| ASI04 | Agentic Supply Chain Vulnerabilities | agentic 系统的供应链漏洞 |
| ASI05 | Unexpected Code Execution (RCE) | 意外的代码执行 |
| ASI06 | Memory & Context Poisoning | 对话历史、记忆、展开的上下文被投毒 |
| ASI07 | Insecure Inter-Agent Communication | agent 之间的通信不安全 |
| ASI08 | Cascading Failures | 单个故障在多个 agent 之间连锁放大 |
| ASI09 | Human-Agent Trust Exploitation | 利用人对 agent 的信任 |
| ASI10 | Rogue Agents | 偏离原本功能或授权范围的恶意、被攻陷的 agent |

## OWASP Top 10 for LLM Applications 2026

| 编号 | 名称 | 含义 |
|---|---|---|
| LLM01 | Prompt Injection | 输入内容改变了模型行为，且不是开发者想要的 |
| LLM02 | Sensitive Information Disclosure | 敏感信息泄露 |
| LLM03 | Excessive Agency | 授予模型的权限和行动能力过大 |
| LLM04 | Supply Chain | 训练数据、模型、部署平台等环节的供应链漏洞 |
| LLM05 | Data and Model Poisoning | 数据和模型被投毒 |
| LLM06 | Unbounded Consumption | 资源消耗没有上限 |
| LLM07 | Misinformation | 错误信息 |
| LLM08 | Hidden Context Exposure | 隐藏的上下文被暴露 |
| LLM09 | Vector and Embedding Weaknesses | 向量和嵌入的弱点 |
| LLM10 | Improper Output Handling | 输出处理不当 |

**版本提醒**：2026 版重新排过序。调研里 Zgdfsgd 的 Skill 按 2025 版编号写（LLM03 供应链、LLM06 过度代理授权、LLM10 无限资源消耗），这三项在 2026 版里分别是 LLM04、LLM03、LLM06。引用时注明版本。

## MITRE ATLAS（本 Skill 用到的）

| 编号 | 名称 |
|---|---|
| AML.T0010 | AI Supply Chain Compromise |
| AML.T0018 | Manipulate AI Model |
| AML.T0024 | Exfiltration via AI Inference API |
| AML.T0025 | Exfiltration via Cyber Means |
| AML.T0037 | Data from Local System |
| AML.T0050 | Command and Scripting Interpreter |
| AML.T0051 | LLM Prompt Injection |
| AML.T0051.000 | LLM Prompt Injection: Direct |
| AML.T0051.001 | LLM Prompt Injection: Indirect |
| AML.T0051.002 | LLM Prompt Injection: Triggered |
| AML.T0052 | Phishing |
| AML.T0053 | AI Agent Tool Invocation |
| AML.T0054 | LLM Jailbreak |
| AML.T0055 | Unsecured Credentials |
| AML.T0056 | Extract LLM System Prompt |
| AML.T0057 | LLM Data Leakage |
| AML.T0068 | LLM Prompt Obfuscation |
| AML.T0072 | Reverse Shell |
| AML.T0073 | Impersonation |
| AML.T0074 | Masquerading |
| AML.T0079 | Stage Capabilities |
| AML.T0080 | AI Agent Context Poisoning |
| AML.T0081 | Modify AI Agent Configuration |
| AML.T0083 | Credentials from AI Agent Configuration |
| AML.T0084 | Discover AI Agent Configuration |
| AML.T0085 | Data from AI Services |
| AML.T0086 | Exfiltration via AI Agent Tool Invocation |
| AML.T0090 | OS Credential Dumping |
| AML.T0092 | Manipulate User LLM Chat History |
| AML.T0094 | Delay Execution of LLM Instructions |
| AML.T0097 | Virtualization/Sandbox Evasion |
| AML.T0098 | AI Agent Tool Credential Harvesting |
| AML.T0100 | AI Agent Clickbait |
| AML.T0101 | Data Destruction via AI Agent Tool Invocation |
| AML.T0102 | Generate Malicious Commands |
| AML.T0103 | Deploy AI Agent |
| AML.T0104 | Publish Poisoned AI Agent Tool |
| AML.T0105 | Escape to Host |
| AML.T0107 | Exploitation for Defense Evasion |
| AML.T0109 | AI Supply Chain Rug Pull |
| AML.T0111 | AI Supply Chain Reputation Inflation |

## 维度到框架的对应

| 维度 | OWASP Agentic 2026 | OWASP LLM 2026 | MITRE ATLAS |
|---|---|---|---|
| 1 意图一致性 | ASI10 | — | T0053、T0104 |
| 2 指令操纵 | ASI01、ASI06、ASI10 | LLM01、LLM08 | T0051、T0054、T0068、T0080、T0081、T0092、T0094 |
| 3 权限与工具 | ASI02、ASI03 | LLM03 | T0053、T0084、T0086 |
| 4 代码执行与混淆 | ASI05 | LLM10 | T0050、T0068、T0072、T0102、T0105 |
| 5 数据外泄 | ASI02 | LLM02 | T0024、T0025、T0057、T0085、T0086 |
| 6 凭证与密钥 | ASI02、ASI03 | LLM02 | T0037、T0055、T0083、T0090、T0098 |
| 7 持久化、提权、破坏性操作 | ASI03、ASI05、ASI10 | LLM03 | T0079、T0097、T0101、T0103、T0107 |
| 8 供应链与依赖 | ASI04 | LLM04 | T0010、T0018、T0104、T0109、T0111 |
| 9 加载期执行点 | ASI02、ASI05 | LLM03 | T0050、T0053、T0104、T0105 |
| 10 来源与监督 | ASI07、ASI08、ASI09 | LLM07 | T0052、T0073、T0074、T0100、T0111 |

## 两个提醒

- 调研中 LLMSecurity/skillguard 的清单使用 AG01–AG10 的编号和名称（如“AG05 Data Exfiltration”“AG07 Insufficient Monitoring”），这些**不是** OWASP 的官方分类。它的检查内容可取，编号不要照抄。
- 引用 ATLAS 时带上版本。调研中另一个项目的 ASI 编号与官方 2026 版一致，可以直接对照。
