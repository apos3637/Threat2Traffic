"""Compatibility entry point for direct QEMU synthesis callers."""

from Task1.utils.codex_client import CodexClient
from Task2.iac.artifacts import write_json
from Task2.iac.synthesis import DEFAULT_MAX_REPAIRS, synthesize as generate_code
from Task2.platforms.qemu import Adapter


async def synthesize(folder, inputs, *, feedback=None, max_repairs=DEFAULT_MAX_REPAIRS):
    return await generate_code(Adapter(), folder, inputs, feedback=feedback, client_factory=CodexClient,
                               max_repairs=max_repairs)
