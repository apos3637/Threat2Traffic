"""Validate the extra provider environment supplied by a trusted platform."""

import json
import re

from .adapter import PlatformAdapter


# Keep Terraform's CLI, executable lookup, dynamic loaders and local runners
# under the caller's control. Only the adapter selects provider credentials.
_RESERVED = {
    "PATH", "HOME", "TMP", "TEMP", "TMPDIR", "PWD", "OLDPWD", "SHELL", "ENV",
    "BASH_ENV", "SHELLOPTS", "CDPATH", "IFS", "ZDOTDIR", "CHECKPOINT_DISABLE",
    "NODE_OPTIONS", "RUBYOPT", "PERL5OPT", "JAVA_TOOL_OPTIONS",
}
_RESERVED_PREFIXES = ("TF_", "TERRAFORM_", "LD_", "DYLD_", "PYTHON", "XDG_", "GIT_")


def terraform_env(adapter: PlatformAdapter) -> dict[str, str]:
    """Return a checked copy of explicit additions, never the inherited environment."""
    extra = adapter.terraform_env()
    if type(extra) is not dict:
        raise ValueError("Platform Terraform environment must be a dictionary")
    result = {}
    for key, value in extra.items():
        if (type(key) is not str or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key)
                or type(value) is not str or "\0" in value):
            raise ValueError("Invalid platform environment variable")
        if key.upper() in _RESERVED or key.upper().startswith(_RESERVED_PREFIXES):
            raise ValueError("Platform environment cannot override Terraform isolation")
        result[key] = value
    return result


def redact_diagnostic(text: str, extra: dict[str, str]) -> str:
    """Mask provider values in displayed diagnostics before any truncation."""
    values = {value for value in extra.values() if value}
    # A provider can also quote a value inside an error message.
    escaped = {json.dumps(value, ensure_ascii=False)[1:-1] for value in values}
    for value in sorted(values | escaped, key=len, reverse=True):
        text = text.replace(value, "[redacted]")
    return text
