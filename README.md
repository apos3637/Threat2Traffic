# Threat2Traffic 1.5

[中文](README.zh-CN.md) · [Platform adapters](docs/platform-adapters.md)

In our Threat2Traffic paper, we showed how a multi-agent system can use threat intelligence to analyze malware behavior, reconstruct and deploy the environment a sample needs, and capture the network traffic the sample generates as it runs.

The rapid progress of LLM agents over the past six months prompted me to revisit the original implementation. I realized that the way we called and coordinated agents made it hard to get the most out of today’s models. In 1.5, I added Codex CLI as an option for analysis. I also use it to generate infrastructure code and review deployment plans. The idea is simple. **As models get better, Threat2Traffic should get better with them.**

We’ve kept the core two-stage method from the paper. In the first stage, multiple agents extract evidence from static analysis reports, behavior logs, and external threat intelligence. They use a shared evidence graph to cross-check their conclusions, identify runtime dependencies, and produce a structured environment specification. In the second stage, agents turn that specification into infrastructure as code (IaC) and use feedback from syntax and semantic checks to refine the code before deployment.

We’ve also separated the platform adapter layer from analysis and IaC generation. If your hardware or deployment needs differ, you can ask your coding agent to use the [adapter interface](Task2/iac/adapter.py) and [implementation guide](docs/platform-adapters.md) to build and test a new adapter. It can reuse the analysis results and evidence graph produced by the core workflow.

## 1. Setup

Install Python 3.14 and [uv](https://github.com/astral-sh/uv). (The examples below use [Codex CLI](https://github.com/openai/codex) to demonstrate the improvements in 1.5. For analysis, you can still call the OpenAI API directly with `--backend openai` or configure API access through Codex.) If you already have the source, start with `uv sync --frozen` in the repository root.

```bash
git clone https://github.com/apos3637/Threat2Traffic.git
cd Threat2Traffic
uv sync --frozen
codex login status
cp -n Task1/.env.example Task1/.env
chmod 600 Task1/.env
```

Run `codex login` if needed. Set `VT_API_KEY` in `Task1/.env` and set the shell variable `SAMPLE_SHA256` to the file hash you want to look up.

## 2. Generate a plan

Make Terraform 1.4 or later available on `PATH` or at `.tools/terraform`. Select a platform and create a local profile. The adapter bundled with 1.5 works with VirusTotal reports for Linux ARM64 ELF files. Generating a plan does not start a VM.

```bash
uv run --frozen python -m Task2.cli platforms --json
PLATFORM=qemu
PROFILE=Task2/profiles/ubuntu-arm64.local.yaml
cp -n Task2/profiles/qemu.yaml "$PROFILE"
```

In `$PROFILE`, set the limits for `vcpus`, `memory_mb`, and optionally `disk_gib` to match your available resources. The following command queries VirusTotal, analyzes the evidence, designs the environment, generates Terraform code, and reviews the resulting plan.

```bash
uv run --frozen python -m Task2.cli iac --platform "$PLATFORM" \
  --profile "$PROFILE" --hash "$SAMPLE_SHA256" --json
```

When the status is `planned`, set the shell variable `RUN` to the `directory` path in the JSON response. Keep the entire directory and the dependencies cached in `.tools/`.

| What to inspect | Files |
|---|---|
| Report sources, observations, and cross-validation | `sources.json`, `analysis.json`, `graph.json`, `deliberation.json` |
| Platform-independent requirements, design choices, and rationale | `task1-spec.json`, `requirements.json`, `spec.json` |
| Terraform code, variables, actual plan, and review history | `main.tf.json`, `terraform.tfvars.json`, `plan.json`, `operations.json` |

For analysis alone, run `uv run --frozen python -m Task2.cli analyze --hash "$SAMPLE_SHA256" --json`. Set `ANALYSIS` to the returned directory. In the `iac` command, replace `--hash "$SAMPLE_SHA256"` with `--analysis "$ANALYSIS"` to reuse the same evidence and redesign the environment for a different platform.

## 3. Deployment example

Earlier versions supported libvirt and KVM. This example uses the QEMU/HVF adapter we tested for 1.5 to deploy and verify the environment designed in step 2.

You’ll need macOS on ARM64, QEMU with EDK2 firmware, `qemu-img`, `hdiutil`, and Wireshark’s `tshark` and `mergecap`. The runner uses a verified Ubuntu base image with a disposable write overlay.

<details>
<summary>Prepare the base image and check the host</summary>

```bash
mkdir -p .tools
IMAGE=ubuntu-24.04-minimal-cloudimg-arm64.img
if [ ! -f ".tools/$IMAGE" ]; then
  curl -fL "https://cloud-images.ubuntu.com/minimal/releases/noble/release-20261211/$IMAGE" -o ".tools/$IMAGE"
fi
printf '%s  %s\n' 7796da5675bf13d2a9b7308b51b655433c4d405b5740994c75bab60ecb72b200 ".tools/$IMAGE" | shasum -a 256 -c -
uv run --frozen python -m Task2.cli qemu-check --profile "$PROFILE" --require-offline --json
```

`image` specifies the disk that `qemu-check` inspects. The VM always boots from the base image above. If you set `disk_gib`, `qemu-check` also verifies the inspected disk’s actual virtual capacity.

</details>

Run the first command to validate the generated code independently. Run the second command only if `valid` is `true`. The `--replay` option verifies the saved design and code and recalculates the plan without querying VirusTotal or calling a model. Deployment requires an explicit `--apply`.

```bash
uv run --frozen python -m Task2.cli validate --platform "$PLATFORM" \
  --hcl "$RUN/main.tf.json" --json
uv run --frozen python -m Task2.cli iac --platform "$PLATFORM" \
  --profile "$PROFILE" --replay "$RUN" --apply --json
```

When the status is `completed`, open the **new directory** returned by this run. Check `guest.json` for software versions and listening services, then open `traffic.pcap` to inspect the test traffic. Use the conclusion IDs in `trace.json` to trace the measurements back to the evidence graph and the original reports.

To have the agents handle analysis, deployment, traffic capture, and review in a single run, add `--apply` to the `iac` command in step 2. A fresh hash lookup generates a new design.
