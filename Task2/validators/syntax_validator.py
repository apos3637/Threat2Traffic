"""Syntax validator (V_Γ) using terraform validate."""

import asyncio
import json
import os
import re
import shutil
import tempfile
import time
from pathlib import Path

from Task1.utils.codex_client import parse_object
from Task2.iac.adapter import PlatformAdapter
from Task2.iac.artifacts import identity, read, same_json
from Task2.iac.environment import redact_diagnostic, terraform_env
from Task2.models import (
    ValidationResult,
    ValidationIssue,
    ValidationTier,
    ValidationSeverity,
)


class TerraformBundle:
    """Snapshot a platform-reviewed JSON configuration before invoking Terraform."""

    def __init__(self, path: Path, adapter: PlatformAdapter):
        if path.name != "main.tf.json":
            raise ValueError("Terraform bundle validation requires main.tf.json")

        folder = path.parent
        for item in folder.iterdir():
            # Standalone validation also accepts unversioned, four-file bundles.
            if item.name == "platform.json" and not same_json(read(folder, item.name), identity(adapter)):
                raise ValueError(
                    f"platform.json does not match {adapter.name!r} version {adapter.version}. "
                    "Check --platform and the adapter version."
                )
            if (item.name.endswith((".tf", ".tf.json", ".tfvars", ".tfvars.json"))
                    and item.name not in {"main.tf.json", "terraform.tfvars.json"}):
                raise ValueError(f"Unexpected additional Terraform file: {item.name}")

        self.adapter = adapter
        self.source = path.read_text(encoding="utf-8", newline="")
        document = parse_object(self.source)
        inputs = read(folder, "inputs.json")
        design = read(folder, "requirements.json")
        adapter.check_design(design, inputs)
        self.resolved = adapter.validate_iac(document, design, inputs)
        parameters = adapter.parameters(design, inputs)
        if not same_json(read(folder, "terraform.tfvars.json"), parameters):
            raise ValueError("terraform.tfvars.json differs from approved parameters")
        self.tfvars = json.dumps(parameters, allow_nan=False)

    def check_plan(self, raw: str) -> None:
        self.adapter.check_plan(parse_object(raw), self.resolved)


class TerraformValidator:
    """Common binary lookup and subprocess handling for both validation tiers."""

    def __init__(self, terraform_path: str = "terraform"):
        self.terraform_path = terraform_path
        if terraform_path == "terraform":
            self.terraform_path = self.find_terraform() or terraform_path

    @staticmethod
    def find_terraform() -> str | None:
        local = Path(__file__).resolve().parents[2] / ".tools" / "terraform"
        return shutil.which("terraform") or shutil.which(str(local))

    @staticmethod
    def is_available() -> bool:
        return TerraformValidator.find_terraform() is not None

    @staticmethod
    def _stage(hcl_code: str | TerraformBundle, folder: Path, *, plan: bool = False) -> dict:
        """Stage only reviewed JSON from memory and return subprocess options for this tier."""
        if not isinstance(hcl_code, TerraformBundle):
            (folder / "main.tf").write_text(hcl_code, encoding="utf-8")
            return {"isolated": False}

        (folder / "main.tf.json").write_text(hcl_code.source, encoding="utf-8", newline="")
        if plan:
            (folder / "terraform.tfvars.json").write_text(hcl_code.tfvars, encoding="utf-8")
        env = terraform_env(hcl_code.adapter)
        return {"isolated": True, "terraform_env": env} if env else {"isolated": True}

    async def _run_command(
        self,
        cmd: list,
        cwd: str,
        timeout: float,
        *,
        isolated: bool = False,
        terraform_env: dict[str, str] | None = None,
    ) -> dict:
        """Run a command asynchronously."""
        env = None
        if isolated:
            # No inherited TF_CLI_ARGS, variable overrides or user CLI configuration.
            env = {"HOME": cwd, "PATH": os.defpath, "CHECKPOINT_DISABLE": "1", "TF_IN_AUTOMATION": "1"}
            if terraform_env:
                env.update(terraform_env)
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=cwd,
                env=env,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            stdout, stderr = await asyncio.wait_for(
                proc.communicate(),
                timeout=timeout,
            )

            return {
                "returncode": proc.returncode,
                "stdout": stdout.decode("utf-8", errors="replace"),
                "stderr": stderr.decode("utf-8", errors="replace"),
            }
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            raise


class SyntaxValidator(TerraformValidator):
    """Syntax validator using terraform validate.

    This implements the V_Γ tier of validation for native HCL and reviewed JSON.
    """

    async def validate(
        self,
        hcl_code: str | TerraformBundle,
        timeout: float = 120.0,
    ) -> ValidationResult:
        """Validate Terraform syntax.

        Args:
            hcl_code: Native HCL source or a checked Terraform bundle
            timeout: Maximum time to wait for validation

        Returns:
            ValidationResult with any syntax errors
        """
        start_time = time.time()
        issues = []

        # Create temporary directory for Terraform files
        temp_dir = tempfile.mkdtemp(prefix="tf_validate_")
        extra = {}

        try:
            options = self._stage(hcl_code, Path(temp_dir))
            extra = options.get("terraform_env", {})

            # Run terraform init (provider-only, no backend)
            init_result = await self._run_command(
                [self.terraform_path, "init", "-backend=false", "-input=false"],
                cwd=temp_dir,
                timeout=timeout,
                **options,
            )

            if init_result["returncode"] != 0:
                # Parse init errors
                diagnostic = redact_diagnostic(init_result["stderr"], extra)
                init_issues = self._parse_init_errors(diagnostic)
                issues.extend(init_issues)
                if not any(i.severity == ValidationSeverity.ERROR for i in init_issues):
                    issues.append(ValidationIssue(
                        tier=ValidationTier.SYNTAX,
                        severity=ValidationSeverity.ERROR,
                        message=f"terraform init failed: {diagnostic[:500]}",
                    ))

            # Run terraform validate
            validate_result = await self._run_command(
                [self.terraform_path, "validate", "-json"],
                cwd=temp_dir,
                timeout=timeout / 2,
                **options,
            )

            # Parse validate output
            validate_issues = self._parse_validate_output(
                validate_result["stdout"],
                validate_result["stderr"],
                validate_result["returncode"],
                extra=extra,
            )
            issues.extend(validate_issues)

        except asyncio.TimeoutError:
            issues.append(ValidationIssue(
                tier=ValidationTier.SYNTAX,
                severity=ValidationSeverity.ERROR,
                message=f"Validation timed out after {timeout}s",
            ))
        except Exception as e:
            issues.append(ValidationIssue(
                tier=ValidationTier.SYNTAX,
                severity=ValidationSeverity.ERROR,
                message=f"Validation failed: {redact_diagnostic(str(e), extra)}",
            ))
        finally:
            # Clean up temp directory
            shutil.rmtree(temp_dir, ignore_errors=True)

        duration = time.time() - start_time
        has_errors = any(i.severity == ValidationSeverity.ERROR for i in issues)

        return ValidationResult(
            valid=not has_errors,
            tier=ValidationTier.SYNTAX,
            issues=issues,
            duration_seconds=duration,
        )

    def _parse_init_errors(self, stderr: str) -> list[ValidationIssue]:
        """Parse terraform init error output."""
        issues = []

        # Common init error patterns
        patterns = [
            (r"Error: (.+)", ValidationSeverity.ERROR),
            (r"Warning: (.+)", ValidationSeverity.WARNING),
            (r"provider .+ not found", ValidationSeverity.ERROR),
        ]

        for pattern, severity in patterns:
            matches = re.finditer(pattern, stderr, re.IGNORECASE)
            for match in matches:
                issues.append(ValidationIssue(
                    tier=ValidationTier.SYNTAX,
                    severity=severity,
                    message=match.group(1) if match.lastindex else match.group(0),
                ))

        return issues

    def _parse_validate_output(
        self,
        stdout: str,
        stderr: str,
        returncode: int,
        *,
        extra: dict[str, str] | None = None,
    ) -> list[ValidationIssue]:
        """Parse terraform validate -json output."""
        issues = []
        extra = extra or {}

        # Try to parse JSON output
        try:
            data = parse_object(stdout)

            if data.get("valid") is not True or returncode:
                for diag in data.get("diagnostics", []):
                    severity = (
                        ValidationSeverity.ERROR
                        if diag.get("severity") == "error"
                        else ValidationSeverity.WARNING
                    )

                    # Extract location info
                    range_info = diag.get("range", {})
                    filename = range_info.get("filename")
                    start = range_info.get("start", {})
                    line = start.get("line")
                    column = start.get("column")

                    message = diag.get("summary", "")
                    if diag.get("detail"):
                        message += f": {diag['detail']}"
                    issues.append(ValidationIssue(
                        tier=ValidationTier.SYNTAX,
                        severity=severity,
                        message=redact_diagnostic(message, extra),
                        file=redact_diagnostic(filename, extra) if isinstance(filename, str) else None,
                        line=line if type(line) is int else None,
                        column=column if type(column) is int else None,
                    ))

                if not any(i.severity == ValidationSeverity.ERROR for i in issues):
                    issues.append(ValidationIssue(
                        tier=ValidationTier.SYNTAX,
                        severity=ValidationSeverity.ERROR,
                        message=f"terraform validate failed (exit code {returncode})",
                    ))
            return issues

        except (ValueError, KeyError):
            pass

        # Fall back to text parsing
        if returncode != 0:
            # Parse text errors
            error_pattern = r"Error: (.+?)(?:\n\n|\Z)"
            diagnostic = redact_diagnostic(stderr + stdout, extra)
            for match in re.finditer(error_pattern, diagnostic, re.DOTALL):
                issues.append(ValidationIssue(
                    tier=ValidationTier.SYNTAX,
                    severity=ValidationSeverity.ERROR,
                    message=match.group(1).strip()[:500],
                ))

            if not issues:
                issues.append(ValidationIssue(
                    tier=ValidationTier.SYNTAX,
                    severity=ValidationSeverity.ERROR,
                    message=f"terraform validate failed (exit code {returncode})",
                ))

        else:
            issues.append(ValidationIssue(
                tier=ValidationTier.SYNTAX,
                severity=ValidationSeverity.ERROR,
                message="terraform validate did not return JSON",
            ))
        return issues
