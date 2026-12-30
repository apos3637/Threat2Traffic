# 平台适配器

[中文说明](../README.zh-CN.md) · [English README](../README.md)

[Task1 分析](../Task2/iac/analysis.py)输出通用规格 `spec`、观测摘要 `summary` 和结论对应的证据路径 `conclusions`。[共享流程](../Task2/iac/pipeline.py)负责调用模型和 Terraform、保存结果并组织审核。适配器负责把分析结果与本地硬件条件结合起来，限定可用资源，校验设计和计划。

目前只内置 [QEMU/HVF](../Task2/platforms/qemu.py)（平台名 `qemu`）。接入其他平台只需新增适配层和对应测试，Task1 和共享流程保持不变。

## 在不同平台复用分析

在仓库根目录操作。已有分析或实验目录时，直接将它的路径赋给 `ANALYSIS`，跳过第一条命令。需要新建分析时，配置 `VT_API_KEY`，登录 Codex CLI，将自己的 SHA-256 赋给 `SAMPLE_SHA256`，再运行以下命令。

```bash
uv run --frozen python -m Task2.cli analyze --hash "$SAMPLE_SHA256" --json
```

新建分析后，将返回的 `directory` 赋给 `ANALYSIS`。用 `platforms` 查看可用平台，将目标平台名和本地配置路径分别赋给 `PLATFORM` 和 `PROFILE`。生成计划需要 Codex CLI 和 Terraform。

```bash
uv run --frozen python -m Task2.cli platforms --json
uv run --frozen python -m Task2.cli iac --platform "$PLATFORM" \
  --profile "$PROFILE" --analysis "$ANALYSIS" --json
```

更换平台时只调整 `PLATFORM` 和 `PROFILE`。`--analysis` 会核对并复用分析证据，再为目标平台重新设计和生成计划。默认不部署。

将规划结果中的 `directory` 赋给 `RUN`，保留完整目录，用以下命令独立校验生成的配置、变量和计划。

```bash
uv run --frozen python -m Task2.cli validate --platform "$PLATFORM" \
  --hcl "$RUN/main.tf.json" --json
```

若原平台支持离线重放，可在上面的 `iac` 命令中将 `--analysis "$ANALYSIS"` 换成 `--replay "$RUN"`，沿用原平台和配置。重放会复用生成文件、重新计算计划，跳过 VirusTotal 查询和模型调用。

## 让编程 Agent 接入自己的平台

1. 告诉 Agent 目标平台、可用硬件、资源上限、隔离要求和验收条件。让它先读 [PlatformAdapter](../Task2/iac/adapter.py)、[注册表](../Task2/iac/registry.py) 和共享流程，参考 QEMU/HVF 的实现，确认哪些需求能由目标平台满足。
2. 让 Agent 在 `Task2/platforms/<name>.py` 导出可无参实例化的 `Adapter` 类，继承 `PlatformAdapter`。`name` 与模块名一致且唯一，定义 `design_prompt` 和 `terraform_prompt`，先实现下表中的六个方法。独立安装的包也可以通过 `threat2traffic.platforms` 入口点注册。
3. 让 Agent 补充平台测试，覆盖正常计划、资源超限、未授权资源和计划与设计不一致的情况。用 `platforms` 确认注册，再用已有分析目录生成计划并独立校验。

| 方法 | 职责 |
|---|---|
| `load_profile(path)` | 在本地读取并解析平台配置。 |
| `build_inputs(profile, analysis)` | 拒绝无法满足的必需条件，只向设计模型提供脱敏约束。 |
| `check_design(design, inputs)` | 检查字段、类型和取值范围，拒绝不符合约束的设计。 |
| `parameters(design, inputs)` | 返回写入 `terraform.tfvars.json` 的变量字典。 |
| `validate_iac(doc, design, inputs)` | 在 Terraform 初始化前检查资源、提供器、引用和执行入口，返回预期资源或输出。 |
| `check_plan(plan, resolved)` | 将 `terraform show -json` 的结果与预期值比对，发现偏差时抛出异常。 |

可用以下命令检查共享流程、注册和校验逻辑。新平台的测试需另外运行。

```bash
uv run --frozen python -m pytest -q tests/test_platform_pipeline.py \
  tests/test_platform_registry.py tests/test_platform_validation.py
```

确认依赖可离线准备后再启用 `supports_replay`。需要部署时，设置 `apply_stage` 并实现 `verify_apply(folder, design)`，返回脱敏的验收结果。只有显式传入 `--apply` 才会请求部署。
