# Threat2Traffic 1.5

[English](README.md) · [平台适配指南](docs/platform-adapters.md)

在 Threat2Traffic 论文中，我们展示了多智能体系统如何根据威胁情报分析恶意样本的行为，重建并部署样本所需的运行环境，再捕获样本运行时产生的网络流量。

过去半年里，LLM Agent 的快速进步让我重新审视了最初的实现。我意识到，沿用当时的调用和协作方式，很难充分发挥今天这些 Agent 的能力。于是，我在 1.5 中为分析阶段增加了 Codex CLI 这个选项，也用它来生成基础设施代码、审核部署计划。我的想法很简单，**模型变强了，Threat2Traffic 也该跟着变强。** 

我们保留了论文中的核心两阶段方法。第一阶段，多个 Agent 从静态分析报告、行为日志和外部威胁情报中提取证据，借助共享证据图交叉验证各自的判断，确定运行依赖并形成结构化的环境规格。第二阶段，Agent 将这份规格转化为基础设施代码（IaC），并在部署前根据语法和语义校验的结果修正代码。

我们也把平台适配层从分析和 IaC 生成流程中独立出来了。如果你的硬件或部署需求不同，可以让编程 Agent 参考[适配器接口](Task2/iac/adapter.py)和[开发指南](docs/platform-adapters.md)，开发并测试新的适配器，复用核心机制产出的分析结果和证据图。

## 1. 准备工作

安装 Python 3.14 和 [uv](https://github.com/astral-sh/uv)（下文使用 [Codex CLI](https://github.com/openai/codex) 调用模型来展现增强的部分，原API调用方式仍支持，并且，Codex中配置API是非常方便的，两种方法都可以）。如果已有源码，直接在项目根目录从 `uv sync --frozen` 开始。

```bash
git clone https://github.com/apos3637/Threat2Traffic.git
cd Threat2Traffic
uv sync --frozen
codex login status
cp -n Task1/.env.example Task1/.env
chmod 600 Task1/.env
```

尚未登录时执行 `codex login`。在 `Task1/.env` 中填写 `VT_API_KEY`，并在当前终端把要查询的文件哈希赋给 `SAMPLE_SHA256`。

## 2. 生成计划

将 Terraform 1.4 或更高版本放在 PATH 或项目的 `.tools/terraform`。选择平台并创建本地配置。此版本内置适配器面向 Linux ARM64 ELF 报告，生成计划时不会启动虚拟机。

```bash
uv run --frozen python -m Task2.cli platforms --json
PLATFORM=qemu
PROFILE=Task2/profiles/ubuntu-arm64.local.yaml
cp -n Task2/profiles/qemu.yaml "$PROFILE"
```

在 `$PROFILE` 中按实际资源设置 `vcpus`、`memory_mb` 和可选的 `disk_gib` 上限。执行以下命令，系统将查询 VirusTotal、分析证据、生成环境设计和 Terraform 代码，再审核计划。

```bash
uv run --frozen python -m Task2.cli iac --platform "$PLATFORM" \
  --profile "$PROFILE" --hash "$SAMPLE_SHA256" --json
```

返回 `planned` 后，把 JSON 中的 `directory` 路径赋给终端变量 `RUN`。请保留整个目录以及 `.tools/` 中缓存的依赖。

| 检查内容 | 文件 |
|---|---|
| 报告来源、观测和交叉验证 | `sources.json`、`analysis.json`、`graph.json`、`deliberation.json` |
| 通用需求、设计选择及依据 | `task1-spec.json`、`requirements.json`、`spec.json` |
| Terraform 代码、变量、实际计划和审核记录 | `main.tf.json`、`terraform.tfvars.json`、`plan.json`、`operations.json` |

只做分析时，运行 `uv run --frozen python -m Task2.cli analyze --hash "$SAMPLE_SHA256" --json`。把分析目录赋给 `ANALYSIS`，在 `iac` 中用 `--analysis "$ANALYSIS"` 替换 `--hash "$SAMPLE_SHA256"`，即可在不同平台上复用相同证据并重新设计环境。

## 3. 实际部署示例

这里以内置的 QEMU/HVF 适配器为例，演示如何部署并验证上一步生成的环境。这个示例需要 ARM64 版 macOS、带 EDK2 固件的 QEMU、`qemu-img`、`hdiutil`，以及 Wireshark 的 `tshark` 和 `mergecap`，（过去的版本支持了libvirt接口，和KVM接口，这里用新的，经过适配层验证的进行说明）。运行器使用经过校验的 Ubuntu 基础镜像和一次性写入层。

<details>
<summary>准备基础镜像并检查主机</summary>

```bash
mkdir -p .tools
IMAGE=ubuntu-24.04-minimal-cloudimg-arm64.img
if [ ! -f ".tools/$IMAGE" ]; then
  curl -fL "https://cloud-images.ubuntu.com/minimal/releases/noble/release-20261211/$IMAGE" -o ".tools/$IMAGE"
fi
printf '%s  %s\n' 7796da5675bf13d2a9b7308b51b655433c4d405b5740994c75bab60ecb72b200 ".tools/$IMAGE" | shasum -a 256 -c -
uv run --frozen python -m Task2.cli qemu-check --profile "$PROFILE" --require-offline --json
```

`image` 指定 `qemu-check` 检查的磁盘，实际启动始终使用上面的基础镜像。若显式填写 `disk_gib`，`qemu-check` 会核对被检查磁盘的实际虚拟容量。

</details>

先独立校验生成的代码。确认 `valid` 为 `true` 后，再执行第二条命令。`--replay` 会核验已保存的设计和代码并重新计算计划，不再调用 VirusTotal 或模型。只有显式传入 `--apply` 才会请求部署。

```bash
uv run --frozen python -m Task2.cli validate --platform "$PLATFORM" \
  --hcl "$RUN/main.tf.json" --json
uv run --frozen python -m Task2.cli iac --platform "$PLATFORM" \
  --profile "$PROFILE" --replay "$RUN" --apply --json
```

返回 `completed` 后，在这次返回的**新目录**中查看 `guest.json` 里的软件版本和服务监听记录，打开 `traffic.pcap` 检查通信。用 `trace.json` 中的结论 ID 可以从实测结果追溯到证据图和报告来源。

如需让 Agent 一次完成从分析到部署、抓包和结果审核的流程，可在第 2 步的 `iac` 命令中直接加入 `--apply`。重新查询哈希会生成新设计。
