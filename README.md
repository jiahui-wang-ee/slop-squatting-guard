# Slop-Squatting Guard（防投毒守卫）

**一句话：装包之前先检查一遍，防止你装到 AI 编造出来的假包、或者别人抢注的带毒包。**

> Block AI-hallucinated & newly squatted packages before they hit your machine or CI pipeline. [English README](README_EN.md)

[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](#为什么用它)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## 这是干什么的？

现在很多人用 AI 写代码。AI 有个毛病：会**编造不存在的包名**，比如让你去装一个根本不存在的 `llm-fast-json-helper`。

坏人就盯着这个：他们提前把这些 AI 常编的假名字**注册成真包，里面塞上病毒**。你复制 AI 给的安装命令一运行，就中招了。这种攻击叫 **Slop-Squatting（AI 幻觉包投毒）**。

这个工具就是在你装包**之前**先查一遍：

- 这个包到底存不存在？不存在 → 直接拦下
- 是不是刚注册没几天的新包？新包最可疑 → 拦下
- 名字是不是在仿冒名牌？比如 `reqeusts` 仿冒 `requests` → 拦下
- 有没有源码仓库、有没有介绍、发过几个版本？什么都没有 → 扣分

查完给每个包打一个 **0–100 的风险分**，分太高的直接阻止安装。

支持三个生态：**PyPI（pip）、npm、Cargo（crates.io）**。

## 为什么用它

- **零依赖**：纯 Python 标准库写的，不用装任何第三方包。防毒工具自己不带毒，也方便你审计每一行代码
- **不用联网也能看效果**：自带离线演示
- **能进 CI**：输出支持终端、JSON、Markdown 表格，风险超标自动返回失败码，流水线直接卡住

## 怎么安装

需要 Python 3.9 或更高版本。把仓库克隆下来，装到本地：

```bash
git clone https://github.com/jiahui-wang-ee/slop-squatting-guard.git
cd slop-squatting-guard
pip install -e .
```

装完后，终端里就有 `slopguard` 这个命令了。

不想安装也可以直接跑（在仓库目录里）：

```bash
PYTHONPATH=src python3 -m slopguard --demo
```

## 怎么用

### 1. 先看演示（不用联网，马上能看）

```bash
slopguard --demo
```

会用几个假的威胁包演示拦截效果：幻觉包、仿冒包、新注册包都会被标红拦下，正常包放行。

### 2. 检查几个包安不安全

```bash
# 查 PyPI 的包
slopguard check pypi requests llm-fast-json-helper

# 查 npm 的包
slopguard check npm express react-ai-state-magic
```

### 3. 扫描整个项目

自动找项目里的 `requirements.txt`、`pyproject.toml`、`package.json`、`Cargo.toml`，把里面的依赖全查一遍：

```bash
slopguard scan .
```

### 4. 安全安装（推荐用法）

以后别直接 `pip install` 了，换成这个。它先检查，安全才真的装，有风险直接拦：

```bash
slopguard install pip requests fastapi
slopguard install npm express axios
```

实在要装被拦下的包，加 `--force` 强制（后果自负）：

```bash
slopguard install pip some-package --force
```

### 5. 输出成 JSON 或 Markdown（给 CI 用）

```bash
slopguard scan . --format json
slopguard scan . --format markdown
```

## 输出长什么样

```text
Slop-Squatting Guard Report
====================================================================
[CRITICAL] pypi:huggingface-auto-quantizer-pro   score= 90/100  age=n/a
           - Package does NOT exist on registry (likely AI hallucination / slop-squatting target)
[CRITICAL] pypi:reqeusts                         score=100/100  age=12d
           - Name closely resembles popular package 'requests' (typosquat risk)
           - Newly registered package (12d old < 30d policy threshold)
[HIGH    ] pypi:llm-fast-json-helper             score= 85/100  age=3d
           - Brand-new package registered 3d ago (< 7d high-risk window)
[SAFE    ] pypi:requests                         score=  0/100  age=4800d
           - Established package (4800d old, 152 releases)
--------------------------------------------------------------------
Checked 6 package(s) | Threshold: HIGH | Result: FAIL (4 blocked >= HIGH)
```

怎么看：

| 等级 | 意思 |
|---|---|
| `SAFE` | 安全，老牌包，放心装 |
| `LOW` / `MEDIUM` | 有点可疑，留意一下 |
| `HIGH` | 高风险，默认拦截 |
| `CRITICAL` | 极危险，默认拦截 |

## 怎么改规则（配置文件）

把仓库里的 `.slopguard.example.json` 复制一份，改名 `.slopguard.json` 放到你的项目根目录，就能改拦截标准：

```json
{
  "min_age_days": 30,
  "min_releases": 2,
  "fail_on": "HIGH",
  "allowlist": ["my-internal-helper"],
  "denylist": ["known-bad-package"]
}
```

| 配置项 | 意思 |
|---|---|
| `min_age_days` | 包注册不满多少天算可疑（默认 30 天） |
| `min_releases` | 至少发过几个版本才算可信（默认 2 个） |
| `fail_on` | 风险到哪一级就拦截（默认 `HIGH`） |
| `allowlist` | 白名单：这些包直接放行（比如公司内部包） |
| `denylist` | 黑名单：这些包直接拦截 |

## 放进 GitHub Actions（CI 自动检查）

在你的流水线里加一步，每次提交自动查依赖：

```yaml
- name: Run Slop-Squatting Guard
  run: |
    pip install -e .
    slopguard scan . --format markdown
```

## 目录结构

```text
slop-squatting-guard/
├── README.md                  ← 你正在看的说明（中文，大众版）
├── README_EN.md               ← 英文说明
├── LICENSE                    ← MIT 开源协议
├── CONTRIBUTING.md            ← 怎么参与贡献
├── pyproject.toml             ← Python 包配置
├── .slopguard.example.json    ← 规则配置示例，复制改名就能用
├── .github/workflows/ci.yml   ← 本仓库自己的 CI
├── examples/                  ← 示例依赖文件（拿来试扫描）
│   ├── package.json
│   └── requirements.txt
├── src/slopguard/             ← 工具源码（零依赖，纯标准库）
│   ├── cli.py                 ← 命令行入口（scan / check / install）
│   ├── scanner.py             ← 扫描调度
│   ├── registry.py            ← 去 PyPI / npm / crates.io 查包信息
│   ├── policy.py              ← 风险评分规则
│   ├── parsers.py             ← 解析 requirements.txt 等依赖文件
│   ├── wrapper.py             ← 安全安装代理（先查后装）
│   ├── formatters.py          ← 输出格式（终端 / JSON / Markdown）
│   └── models.py              ← 数据结构
└── tests/
    └── test_slopguard.py      ← 单元测试（11 个）
```

## 跑测试

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## 常见问题

**它会不会误拦正常包？**
有可能。比如公司内部包、刚发布的新版工具。把它们加进配置文件的 `allowlist` 白名单就行。

**它联网吗？**
查包信息时要去 PyPI、npm、crates.io 的官方接口查询。演示模式 `--demo` 不联网。

**它能保证 100% 安全吗？**
不能。没有任何工具能。它拦的是最常见的几种投毒手法（幻觉包、仿冒包、新注册包），是装包前的一道便宜保险，不是杀毒软件。

## 协议

MIT License，见 [LICENSE](LICENSE)。随便用，注明出处即可。
