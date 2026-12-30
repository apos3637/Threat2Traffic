"""Compatibility API for earlier QEMU scripts. New callers use Task2.iac.pipeline."""

from Task2.iac import artifacts
from Task2.iac.analysis import analyze, fetch_report
from Task2.iac.artifacts import ROOT, digest, read
from Task2.iac.pipeline import Pipeline
from Task2.platforms.qemu import Adapter
from . import synthesis
from .operations import review
from .provenance import trace
from .synthesis import synthesize


def _pipeline():
    return Pipeline(Adapter(), root=ROOT, client_factory=synthesis.CodexClient, operator=review)


def generate(profile_path, **kwargs):
    return _pipeline().generate(profile_path, **kwargs)


def stage_runtime(folder, resolved, *, offline):
    return _pipeline().stage_runtime(folder, resolved, offline=offline)


def preflight(folder):
    return artifacts.preflight(Adapter(), folder)


def redesign(folder, decision, *, apply):
    return terraform(_pipeline().revise(folder, decision), apply=apply)


def terraform(folder, *, apply):
    return _pipeline().terraform(folder, apply=apply)


def result_manifest(folder, *, apply, counts=None):
    if apply and counts is None:
        counts = Adapter().verify_apply(folder, read(folder, "requirements.json"))
    return _pipeline().result_manifest(folder, apply=apply, measurements=counts)
