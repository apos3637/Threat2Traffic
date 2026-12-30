"""Terraform invocation shared by all generated bundles."""

import os
from pathlib import Path
import shutil
import subprocess

from Task1.utils.codex_client import parse_object
from .adapter import PlatformAdapter
from .artifacts import require
from .environment import redact_diagnostic, terraform_env


_ERRORS = {
    "Unsupported argument": ("schema", "Remove unsupported arguments from this block."),
    "Unsupported block type": ("schema", "Use only the allowed Terraform block types."),
    "Missing required argument": ("schema", "Supply all required arguments for this block."),
    "Incorrect attribute value type": ("type", "Use the declared JSON type for this attribute."),
    "Unsupported attribute": ("reference", "Reference an attribute available on the selected object."),
    "Reference to undeclared resource": ("reference", "Reference a declared resource by its exact label."),
    "Reference to undeclared input variable": ("reference", "Use only declared input variables."),
    "Invalid reference": ("reference", "Check the object and attribute path in this reference."),
    "Invalid index": ("reference", "Use a key or index present in the referenced collection."),
}


def _errors(command, output):
    if isinstance(output, bytes):
        output = output.decode(errors="replace")
    if not output:
        return
    for raw in ([output] if command == "validate" else output.splitlines()):
        try:
            data = parse_object(raw)
        except (ValueError, RecursionError):
            continue
        errors = data.get("diagnostics", [data.get("diagnostic")])
        if isinstance(errors, list):
            yield from (e for e in errors if isinstance(e, dict) and e.get("severity") == "error")


def failure_diagnostic(command, stdout, stderr):
    """Allow only known categories and source coordinates from Terraform JSON.

    validate returns one object. plan emits one event per line. Providers control
    the diagnostic prose, snippets, paths and addresses, so never return those.
    """
    diagnostic = {"stage": "terraform_" + command, "file": "main.tf.json", "location": "$",
                  "error_type": "terraform_" + command,
                  "hint": "Recheck the Terraform schema, argument types and references against the design."}
    error = next((e for stream in (stdout, stderr) for e in _errors(command, stream)), {})
    summary = error.get("summary")
    if isinstance(summary, str) and summary in _ERRORS:
        diagnostic["error_type"], diagnostic["hint"] = _ERRORS[summary]
    span = error.get("range")
    if isinstance(span, dict) and span.get("filename") == "main.tf.json":
        start = span.get("start")
        if isinstance(start, dict) and all(type(start.get(k)) is int and 0 < start[k] <= 262144
                                          for k in ("line", "column")):
            diagnostic["location"] = f"{start['line']}:{start['column']}"
    return diagnostic


class Terraform:
    def __init__(self, root: Path, folder: Path, adapter: PlatformAdapter):
        local = root / ".tools" / "terraform"
        self.binary = local if local.is_file() else shutil.which("terraform")
        require(self.binary, "Terraform not found in .tools or PATH")
        self.folder = folder
        self.env = {key: os.environ[key] for key in ("PATH", "TMPDIR") if key in os.environ}
        self.env.update(HOME=str(folder), CHECKPOINT_DISABLE="1", TF_IN_AUTOMATION="1")
        self.extra = terraform_env(adapter)
        self.env.update(self.extra)

    def run(self, *args, as_json=False):
        result = subprocess.run([self.binary, *args], cwd=self.folder, env=self.env,
                                timeout=240, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if not as_json or result.returncode:
            output = result.stdout + result.stderr
            if args[0] in ("validate", "plan") and "-json" in args:
                output = f"Terraform {args[0]} succeeded\n"
                if result.returncode:
                    issue = failure_diagnostic(args[0], result.stdout, result.stderr)
                    output = "{file}:{location} [{error_type}] {hint}\n".format(**issue)
            output = redact_diagnostic(output, self.extra)
            with (self.folder / "terraform.log").open("a", encoding="utf-8") as log:
                log.write("terraform " + " ".join(args) + "\n" + output)
            print(output, end="", flush=True)
        result.check_returncode()
        if as_json:
            return parse_object(result.stdout)

    def plan(self) -> dict:
        self.run("init", "-no-color", "-input=false")
        self.run("validate", "-json", "-no-color")
        self.run("plan", "-json", "-no-color", "-input=false", "-out=lab.plan")
        return self.run("show", "-json", "lab.plan", as_json=True)

    def apply(self):
        self.run("apply", "-no-color", "-input=false", "lab.plan")
