"""Compatibility entry point for the QEMU operator."""

from Task1.utils.codex_client import CodexClient
from Task2.iac.operations import review as review_stage
from Task2.platforms.qemu import Adapter


def review(folder, stage, evidence, *, can_revise=False):
    return review_stage(Adapter(), folder, stage, evidence, can_revise=can_revise, client_factory=CodexClient)
