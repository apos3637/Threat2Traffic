"""Discover built-in and installed IaC adapters without importing their code."""

import pkgutil
import re
from importlib import import_module, metadata

from Task2 import platforms
from .adapter import PlatformAdapter


ENTRY_POINT_GROUP = "threat2traffic.platforms"


def _check_name(name: str) -> None:
    if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_-]*", name):
        raise ValueError(f"Invalid platform name {name!r}")


def _discover() -> dict[str, str | metadata.EntryPoint]:
    entries = {}

    def register(name, source):
        _check_name(name)
        if name in entries:
            raise ValueError(f"Duplicate platform registration for {name!r}")
        entries[name] = source

    for module in pkgutil.iter_modules(platforms.__path__):
        if not module.name.startswith("_"):
            register(module.name, f"{platforms.__name__}.{module.name}")
    for point in metadata.entry_points(group=ENTRY_POINT_GROUP):
        register(point.name, point)
    return entries


def list_platforms() -> list[str]:
    """Return the names available for explicit selection, in stable order."""
    return sorted(_discover())


def load_adapter(name: str) -> PlatformAdapter:
    """Instantiate only the adapter registered under the requested name."""
    _check_name(name)
    entries = _discover()
    if name not in entries:
        available = ", ".join(sorted(entries)) or "(none)"
        raise ValueError(f"Unknown platform {name!r}. Available platforms: {available}")

    source = entries[name]
    cls = import_module(source).Adapter if isinstance(source, str) else source.load()
    if not isinstance(cls, type) or not issubclass(cls, PlatformAdapter):
        raise TypeError(f"Platform {name!r} must export a PlatformAdapter class")
    adapter = cls()
    if not isinstance(adapter, PlatformAdapter):
        raise TypeError(f"Platform {name!r} did not construct a PlatformAdapter")
    actual = getattr(adapter, "name", None)
    if actual != name:
        raise ValueError(f"Platform {name!r} returned an adapter named {actual!r}")
    return adapter
