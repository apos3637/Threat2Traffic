#!/usr/bin/env python3
"""CLI for platform-independent Terraform generation and legacy Stage II tools.

Independent subcommands:
  platforms   - List available IaC platforms
  analyze     - Export portable Task1 evidence without selecting a platform
  iac         - Generate and plan Terraform for a selected platform
  qemu-iac    - Alias for iac --platform qemu
  constraint  - Compile platform constraints (LocalSchema) from a spec
  validate    - Run syntax/semantic validation on HCL files
  qemu-check  - Check a local QEMU profile without booting a guest
"""

import argparse
import asyncio
import json
import sys
import tomllib
from contextlib import redirect_stdout
from pathlib import Path

# Add parent to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from Task2.iac.spec import load_spec_from_file


def cmd_platforms(args):
    """List registrations without importing any platform implementations."""
    from Task2.iac.registry import list_platforms

    try:
        names = list_platforms()
    except ValueError as exc:
        if args.json:
            print(json.dumps({"status": "failed", "error": str(exc)}, ensure_ascii=False))
            sys.exit(1)
        sys.exit(str(exc))
    if args.json:
        print(json.dumps({"platforms": names}, indent=2, ensure_ascii=False))
    else:
        for name in names:
            print(name)


def cmd_analyze(args):
    from Task2.iac.analysis import export

    try:
        with redirect_stdout(sys.stderr if args.json else sys.stdout):
            result = export(file_hash=args.hash, report_path=args.report, backend=args.backend)
    except Exception as exc:
        if args.json:
            print(json.dumps({"status": "failed", "error": str(exc)}, ensure_ascii=False))
            sys.exit(1)
        sys.exit(f"Analysis failed: {exc}")
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"Analysis saved to {result['directory']}")


def cmd_iac(args):
    """Generate and plan a lab. Apply only on an explicit --apply."""
    from Task2.iac.registry import load_adapter

    folder = None
    try:
        with redirect_stdout(sys.stderr if args.json else sys.stdout):
            adapter = load_adapter(args.platform)
            from Task2.iac.pipeline import Pipeline

            pipeline = Pipeline(adapter)
            spec = load_spec_from_file(args.spec) if args.spec else None
            folder = pipeline.generate(
                args.profile, file_hash=args.hash, report_path=args.report, spec=spec,
                backend=args.backend, replay=args.replay, analysis_dir=args.analysis,
            )
            result = pipeline.terraform(folder, apply=args.apply)
    except Exception as exc:
        # Third-party adapters can raise their own error types.
        result = {"status": "failed", "error": str(exc)}
        if folder is not None:
            result["directory"] = str(folder)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    if result["status"] == "failed":
        sys.exit(1 if args.json else f"Lab failed: {result['error']}")
    if not args.json:
        print(f"Lab {result['status']}. Results saved to {Path(result['directory']) / 'run.json'}")


# ---------------------------------------------------------------------------
# Subcommand: constraint
# ---------------------------------------------------------------------------

def cmd_constraint(args):
    """Compile platform constraints from spec, or dump full provider schema."""
    from Task2.config import get_config

    provider = args.provider or get_config().default_provider

    # --prompt requires --spec
    if getattr(args, 'prompt', False) and args.spec is None:
        print("Error: --prompt requires --spec", file=sys.stderr)
        sys.exit(1)

    # No --spec: dump the raw provider schema YAML
    if args.spec is None:
        from Task2.schema.registry import SchemaRegistry
        registry = SchemaRegistry()
        schema = registry.get_schema(provider)
        if schema is None:
            print(f"Error: No schema found for provider '{provider}'", file=sys.stderr)
            sys.exit(1)

        yaml_file = registry.mappings_dir / f"{provider}.yaml"
        if yaml_file.exists():
            print(yaml_file.read_text(), end="")
        else:
            print(f"Error: Mapping file not found: {yaml_file}", file=sys.stderr)
            sys.exit(1)
        return

    # With --spec: compile filtered constraints
    if not args.spec.exists():
        print(f"Error: Spec file not found: {args.spec}", file=sys.stderr)
        sys.exit(1)

    try:
        spec = load_spec_from_file(args.spec)
    except Exception as e:
        print(f"Error loading spec file: {e}", file=sys.stderr)
        sys.exit(1)

    from Task2.schema.compiler import ConstraintCompiler
    compiler = ConstraintCompiler()
    local_schema = compiler.compile(spec, provider)

    # --prompt mode: assemble adaptive LLM prompt and write to file
    if args.prompt:
        from Task2.schema.prompt_builder import PromptBuilder

        prompt_text = PromptBuilder(spec, local_schema).build()

        output_dir = Path(__file__).parent / "output"
        output_dir.mkdir(parents=True, exist_ok=True)
        filename = f"{spec.sample_hash[:12]}_prompt.txt"
        output_path = output_dir / filename

        output_path.write_text(prompt_text, encoding="utf-8")
        print(f"Prompt saved to {output_path}")
        return

    output = json.dumps(local_schema.to_dict(), indent=2, ensure_ascii=False)

    if args.json:
        print(output)
    else:
        print(f"Provider: {local_schema.provider}")
        print(f"Required resources: {len(local_schema.required_resources)}")
        for r in local_schema.required_resources:
            print(f"  - {r}")
        print(f"Valid images: {len(local_schema.valid_images)}")
        print(f"Valid instance types: {len(local_schema.valid_instance_types)}")
        print(f"Valid regions: {len(local_schema.valid_regions)}")
        print()
        print(output)


# ---------------------------------------------------------------------------
# Subcommand: qemu-check
# ---------------------------------------------------------------------------

def cmd_qemu_check(args):
    """Check a local VM profile without a Terraform or libvirt connection."""
    import yaml
    from Task2.validators.qemu_hvf import check_profile

    try:
        spec = load_spec_from_file(args.spec) if args.spec else None
        report = check_profile(args.profile, spec, args.require_offline)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, yaml.YAMLError) as exc:
        report = {"valid": False, "errors": [str(exc)], "warnings": []}

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        if "profile" in report:
            profile, host, image = report["profile"], report["host"], report["image"]
            print(f"Host: {host['logical_cpus']} logical CPUs, {host['memory_mb']} MiB RAM")
            print(f"Guest: {profile['os_family']} {profile['architecture']} / "
                  f"{profile['machine']} / {profile['accelerator']} / CPU {profile['cpu']}, "
                  f"{profile['vcpus']} vCPUs, {profile['memory_mb']} MiB RAM")
            print(f"Disk: {profile['image']} ({image['format']}, "
                  f"{image['virtual_bytes'] / 2**30:g} GiB virtual)")
            net = profile["network"]
            print(f"Network: {net['mode']}")
            for rule in net["forwards"]:
                print(f"  {rule['protocol']} {rule['host_address'] or '*'}:{rule['host_port']}"
                      f" -> {rule['guest_address'] or 'guest'}:{rule['guest_port']}")
        for warning in report["warnings"]:
            print(f"[WARNING] {warning}")
        for error in report["errors"]:
            print(f"[ERROR] {error}")
        print("Overall:", "PASS" if report["valid"] else "FAIL")
    sys.exit(0 if report["valid"] else 1)


# ---------------------------------------------------------------------------
# Subcommand: validate
# ---------------------------------------------------------------------------

def cmd_validate(args):
    """Run syntax and/or semantic validation on HCL or generated Terraform."""
    from Task2.models import ValidationIssue, ValidationResult, ValidationSeverity, ValidationTier
    from Task2.validators.syntax_validator import TerraformBundle, SyntaxValidator
    from Task2.validators.semantic_validator import SemanticValidator

    results: list[dict] = []

    async def run_validation():
        if args.hcl.name.endswith(".tf.json"):
            from Task2.iac.registry import load_adapter

            if args.provider not in (None, "qemu"):
                raise ValueError("Use --platform to validate generated Terraform JSON")
            # The bundle checks platform.json. Never select a plugin from file contents.
            platform = args.platform if args.platform is not None else "qemu"
            hcl_code = TerraformBundle(args.hcl, load_adapter(platform))
        else:
            if args.platform is not None:
                raise ValueError("--platform requires a generated main.tf.json")
            hcl_code = args.hcl.read_text(encoding="utf-8")

        if not SyntaxValidator.is_available():
            raise FileNotFoundError("Terraform not found in PATH or .tools/terraform")

        # V_Γ: Syntax validation
        syntax_validator = SyntaxValidator()
        syntax_result = await syntax_validator.validate(hcl_code)
        results.append(syntax_result.to_dict())

        if not args.syntax_only and syntax_result.valid:
            # V_Φ: Semantic validation (only if syntax passes)
            semantic_validator = SemanticValidator()

            # Optionally load provider for provider-specific checks
            provider = None
            if args.provider and not isinstance(hcl_code, TerraformBundle):
                try:
                    provider = _get_provider(args.provider)
                except Exception:
                    pass  # proceed without provider-specific checks

            semantic_result = await semantic_validator.validate(
                hcl_code, provider=provider,
            )
            results.append(semantic_result.to_dict())

    try:
        with redirect_stdout(sys.stderr if args.json else sys.stdout):
            asyncio.run(run_validation())
    except Exception as exc:
        issue = ValidationIssue(
            tier=ValidationTier.SYNTAX, severity=ValidationSeverity.ERROR,
            file=str(args.hcl), message=f"Validation failed: {exc}",
        )
        results.append(ValidationResult(False, ValidationTier.SYNTAX, [issue]).to_dict())

    combined = {
        "file": str(args.hcl),
        "tiers": results,
        "valid": all(r["valid"] for r in results) if results else False,
    }

    if args.json:
        print(json.dumps(combined, indent=2, ensure_ascii=False))
    else:
        for tier_result in results:
            status = "PASS" if tier_result["valid"] else "FAIL"
            tier = tier_result["tier"].upper()
            errors = tier_result["error_count"]
            warnings = tier_result["warning_count"]
            print(f"[{tier}] {status}  errors={errors} warnings={warnings}")
            for issue in tier_result.get("issues", []):
                sev = issue["severity"].upper()
                msg = issue["message"]
                loc = ""
                if issue.get("file"):
                    loc = f" at {issue['file']}"
                    if issue.get("line"):
                        loc += f":{issue['line']}"
                print(f"  [{sev}]{loc}: {msg}")
                if issue.get("suggestion"):
                    print(f"    Suggestion: {issue['suggestion']}")

        print()
        overall = "PASS" if combined["valid"] else "FAIL"
        print(f"Overall: {overall}")

    sys.exit(0 if combined["valid"] else 1)


def _get_provider(provider_name: str):
    """Instantiate a legacy provider for native HCL validation."""
    if provider_name == "tencentcloud":
        from Task2.providers.tencentcloud import TencentCloudProvider
        return TencentCloudProvider()
    if provider_name == "qemu":
        from Task2.providers.qemu import QemuProvider
        return QemuProvider()
    raise ValueError(f"Unknown provider: {provider_name}")


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        if "--json" in sys.argv[1:]:
            print(json.dumps({"status": "failed", "error": message}, ensure_ascii=False))
            self.exit(2)
        super().error(message)


def _add_analysis_arguments(parser):
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--hash", help="Query VirusTotal file and behavior reports by hash")
    source.add_argument("--report", type=Path, help="Local VTClient.get_full_report JSON, skip VT requests")
    parser.add_argument("--backend", choices=["codex", "openai", "report"], default="codex",
                        help="Task1 backend only. The report baseline skips model analysis")
    parser.add_argument("--json", action="store_true", help="Print a JSON result and send logs to stderr")
    return source


def _add_iac_arguments(parser):
    source = _add_analysis_arguments(parser)
    source.add_argument("--spec", type=Path, help="Skip Task1 and design Terraform from a specification")
    source.add_argument("--analysis", type=Path, metavar="DIR",
                        help="Reuse a run's analysis and evidence to design new Terraform for this platform")
    source.add_argument("--replay", type=Path, help="Reuse a saved lab directory offline without model or VT calls")
    parser.add_argument("--profile", type=Path, required=True, help="Target platform profile")
    parser.add_argument("--apply", action="store_true", help="Apply the reviewed Terraform plan")


def parse_args():
    parser = _ArgumentParser(
        description="Threat2Traffic · Analyze reports and generate reviewed Terraform with Codex CLI",
        epilog="Analysis is platform-independent. Select an adapter with iac --platform. "
               "Deployment requires --apply.",
    )

    with (Path(__file__).resolve().parents[1] / "pyproject.toml").open("rb") as project:
        version = tomllib.load(project)["project"]["version"]
    parser.add_argument("--version", action="version", version=f"Threat2Traffic {version}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_platforms = subparsers.add_parser("platforms", help="List installed IaC platforms")
    p_platforms.add_argument("--json", action="store_true", help="Output as JSON only")

    p_analysis = subparsers.add_parser("analyze", help="Export a portable analysis and evidence directory")
    _add_analysis_arguments(p_analysis)

    p_iac = subparsers.add_parser("iac", allow_abbrev=False,
                                  help="Generate and plan Terraform for a selected platform")
    p_iac.add_argument("--platform", required=True, metavar="NAME", help="A name from the platforms command")
    _add_iac_arguments(p_iac)

    p_alias = subparsers.add_parser("qemu-iac", allow_abbrev=False, help="Alias for iac --platform qemu")
    p_alias.set_defaults(platform="qemu")
    _add_iac_arguments(p_alias)

    p_qemu = subparsers.add_parser(
        "qemu-check", help="Check a local QEMU profile without starting a VM",
    )
    p_qemu.add_argument("--profile", type=Path, required=True, help="Local YAML profile")
    p_qemu.add_argument("--spec", type=Path, help="Optional Task1 environment specification JSON")
    p_qemu.add_argument("--require-offline", action="store_true", help="Require no network card")
    p_qemu.add_argument("--json", action="store_true", help="Output as JSON only")

    # --- constraint subcommand ---
    p_constraint = subparsers.add_parser(
        "constraint",
        help="Compile platform constraints (LocalSchema) from a spec",
    )
    p_constraint.add_argument(
        "--spec", type=Path, default=None,
        help="Path to EnvironmentSpecification JSON file (omit to dump full provider schema)",
    )
    p_constraint.add_argument(
        "--provider", type=str, choices=["tencentcloud", "qemu"],
        default=None, help="Target provider (default: from config)",
    )
    p_constraint.add_argument(
        "--json", action="store_true", help="Output as JSON only",
    )
    p_constraint.add_argument(
        "--prompt", action="store_true",
        help="Assemble an adaptive LLM prompt and save to Task2/output/ (requires --spec)",
    )

    # --- validate subcommand ---
    p_validate = subparsers.add_parser(
        "validate",
        help="Validate native Terraform HCL or a generated main.tf.json bundle",
    )
    p_validate.add_argument(
        "--hcl", type=Path, required=True,
        help="Path to native HCL or generated main.tf.json",
    )
    target = p_validate.add_mutually_exclusive_group()
    target.add_argument(
        "--platform", metavar="NAME",
        help="Platform for generated Terraform JSON (defaults to qemu)",
    )
    target.add_argument(
        "--provider", type=str, choices=["tencentcloud", "qemu"],
        default=None, help="Legacy provider for native HCL checks",
    )
    p_validate.add_argument(
        "--syntax-only", action="store_true",
        help="Skip semantic validation (V_Phi), only run syntax (V_Gamma)",
    )
    p_validate.add_argument(
        "--json", action="store_true", help="Output as JSON only",
    )

    return parser.parse_args()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def cli_main():
    args = parse_args()
    if args.command == "platforms":
        cmd_platforms(args)
    elif args.command == "analyze":
        cmd_analyze(args)
    elif args.command in ("iac", "qemu-iac"):
        cmd_iac(args)
    elif args.command == "constraint":
        cmd_constraint(args)
    elif args.command == "validate":
        cmd_validate(args)
    elif args.command == "qemu-check":
        cmd_qemu_check(args)


if __name__ == "__main__":
    cli_main()
