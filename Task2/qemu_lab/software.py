"""Pinned, pure Python wheels for optional services. No guest network access."""

import hashlib
from pathlib import Path

import httpx


# Only the host fetches enabled packages, and only from fixed release URLs.
WHEELS = {
    "dnspython": (
        "ba/5a/18ad964b0086c6e62e2e7500f7edc89e3faa45033c71c1893d34eed2b2de/dnspython-2.8.0-py3-none-any.whl",
        "01d9bbc4a2d76bf0db7c1f729812ded6d912bd318d3b1cf81d30c0f845dbf3af",
    ),
    "dnslib": (
        "16/93/167364f10194e374119b211e475ed8763d7591ae4f7001b304282dde5825/dnslib-0.9.26-py3-none-any.whl",
        "e68719e633d761747c7e91bd241019ef5a2b61a63f56025939e144c841a70e0d",
    ),
    "h11": (
        "04/4b/29cac41a4d98d144bf5f6d33995617b185d14b22401f75ca86f384e87ff1/h11-0.16.0-py3-none-any.whl",
        "63cf8bbe7522de3bf65932fda1d9c2772064ffb3dae62d55932da54b31cb6c86",
    ),
}


def stage_wheels(software: list[str], tools: Path, folder: Path, *, offline=False) -> None:
    for name in sorted(set(software) & WHEELS.keys()):
        path, expected = WHEELS[name]
        cache = tools / Path(path).name
        if cache.exists():
            data = cache.read_bytes()
        elif offline:
            raise ValueError(f"Missing cached wheel: {cache.name}")
        else:
            print(f"Fetching pinned guest dependency {cache.name}", flush=True)
            response = httpx.get("https://files.pythonhosted.org/packages/" + path, timeout=30)
            response.raise_for_status()
            data = response.content
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError(f"Bad guest dependency digest: {cache.name}")
        if not cache.exists():
            tools.mkdir(parents=True, exist_ok=True)
            cache.write_bytes(data)
        (folder / cache.name).write_bytes(data)
