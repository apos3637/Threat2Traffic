"""Read-only checks for Apple Silicon QEMU/HVF profiles and UTM settings."""

import json
import os
import platform
import plistlib
import re
import subprocess
from dataclasses import asdict, dataclass, field
from ipaddress import ip_address
from pathlib import Path

import yaml

from Task1.spec_extractor.models import Architecture, EnvironmentSpecification, OSFamily


def _positive(name: str, value: int) -> None:
    if type(value) is not int or value <= 0:
        raise ValueError(f"{name} must be a positive integer")


@dataclass(frozen=True, order=True)
class Forward:
    protocol: str
    host_address: str
    host_port: int
    guest_port: int
    guest_address: str = ""

    def __post_init__(self):
        if self.protocol not in ("tcp", "udp"):
            raise ValueError("network forward protocol must be tcp or udp")
        for name in ("host_port", "guest_port"):
            port = getattr(self, name)
            _positive(name, port)
            if port > 65535:
                raise ValueError(f"{name} must be at most 65535")
        for address in (self.host_address, self.guest_address):
            if not isinstance(address, str):
                raise ValueError("network addresses must be strings")
            if address:
                ip_address(address)


@dataclass
class Network:
    mode: str
    isolate_from_host: bool = False
    forwards: list[Forward] = field(default_factory=list)

    def __post_init__(self):
        if self.mode not in ("none", "user"):
            raise ValueError("network.mode must be none or user (UTM Emulated)")
        if type(self.isolate_from_host) is not bool:
            raise ValueError("network.isolate_from_host must be a boolean")
        if self.mode == "none" and (self.forwards or self.isolate_from_host):
            raise ValueError("network.mode=none cannot have forwards or host isolation settings")
        bindings = {(f.protocol, f.host_address, f.host_port) for f in self.forwards}
        if len(bindings) != len(self.forwards):
            raise ValueError("duplicate network forward binding")
        self.forwards.sort()


@dataclass
class QemuProfile:
    image: str
    image_format: str
    os_family: str
    architecture: str
    vcpus: int
    memory_mb: int
    network: Network
    machine: str = "virt"
    accelerator: str = "hvf"
    cpu: str = "host"
    disk_gib: int | None = None
    utm_bundle: str | None = None

    @classmethod
    def load(cls, path: Path) -> "QemuProfile":
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("network"), dict):
            raise ValueError("Expected a YAML profile with a network mapping")
        net = data.pop("network")
        forwards = net.pop("forwards", [])
        if not isinstance(forwards, list):
            raise ValueError("network.forwards must be a list")
        network = Network(**net, forwards=[Forward(**f) for f in forwards])
        return cls(**data, network=network)

    def __post_init__(self):
        if not isinstance(self.image, str) or not self.image.strip():
            raise ValueError("image must be a local file path")
        if self.utm_bundle is not None:
            if not isinstance(self.utm_bundle, str) or not self.utm_bundle.strip():
                raise ValueError("utm_bundle must be a directory path")
            if Path(self.image).name != self.image or self.image == "..":
                raise ValueError("UTM image must be a filename inside the bundle's Data directory")
        if self.image_format not in ("qcow2", "raw"):
            raise ValueError("image_format must be qcow2 or raw")
        if OSFamily(self.os_family) == OSFamily.UNKNOWN:
            raise ValueError("Specify the image's os_family")
        if self.architecture not in ("arm64", "aarch64"):
            raise ValueError("Apple Silicon HVF requires an arm64/aarch64 guest")
        self.architecture = "arm64"
        if self.machine != "virt" or self.accelerator != "hvf":
            raise ValueError("This profile requires machine=virt and accelerator=hvf")
        if self.cpu not in ("host", "max") and not (self.utm_bundle and self.cpu == "default"):
            raise ValueError("cpu must be host, max or UTM's default")
        _positive("vcpus", self.vcpus)
        _positive("memory_mb", self.memory_mb)
        if self.disk_gib is not None:
            _positive("disk_gib", self.disk_gib)


def _query(*args: str) -> str:
    """Run only fixed capability queries or qemu-img info on an absolute path."""
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"Cannot query {args[0]}: {exc}") from exc
    if result.returncode:
        raise ValueError(f"{args[0]} failed: {result.stderr.strip() or result.returncode}")
    return result.stdout.strip()


def inspect_host() -> dict:
    if platform.system() != "Darwin" or platform.machine() not in ("arm64", "aarch64"):
        raise ValueError("Run the HVF check on an Apple Silicon Mac with native Python")
    qemu = "qemu-system-aarch64"
    return {
        "logical_cpus": os.cpu_count(),
        "memory_mb": os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") // 2**20,
        "hvf": _query("/usr/sbin/sysctl", "-n", "kern.hv_support") == "1",
        "accelerators": _query(qemu, "-accel", "help").splitlines()[1:],
        "netdevs": _query(qemu, "-machine", "virt", "-netdev", "help").splitlines()[1:],
    }


def inspect_image(path: Path) -> dict:
    if not path.is_file():
        raise ValueError(f"Image file not found: {path}")
    info = json.loads(_query("qemu-img", "info", "--output=json", str(path.resolve())))
    _positive("image virtual-size", info["virtual-size"])
    return {"format": info["format"], "virtual_bytes": info["virtual-size"]}


def _utm_network(cards: list) -> Network:
    if not cards:
        return Network("none")
    if len(cards) != 1 or cards[0]["Mode"] != "Emulated":
        raise ValueError("Expected no UTM network card or one Emulated card")
    card = cards[0]
    forwards = [
        Forward(f["Protocol"].lower(), f.get("HostAddress", ""), f["HostPort"],
                f["GuestPort"], f.get("GuestAddress", ""))
        for f in card.get("PortForward", [])
    ]
    return Network("user", card["IsolateFromHost"], forwards)


def check_utm(bundle: Path, profile: QemuProfile) -> list[str]:
    """Compare the declared profile against the saved VM, never the running guest."""
    with (bundle / "config.plist").open("rb") as file:
        config = plistlib.load(file)
    system, qemu = config["System"], config["QEMU"]
    errors = []
    if config["Backend"] != "QEMU" or qemu["Hypervisor"] is not True:
        errors.append("UTM must use the QEMU backend with Hypervisor enabled")
    if qemu.get("AdditionalArguments"):
        errors.append("UTM has extra QEMU arguments that may override the checked settings")
    if not any(d.get("ImageName") == profile.image and d.get("ImageType") == "Disk"
               for d in config["Drive"]):
        errors.append(f"UTM has no configured disk named {profile.image}")
    actual = {
        "architecture": "arm64" if system["Architecture"] == "aarch64" else system["Architecture"],
        "machine": system["Target"],
        "cpu": system["CPU"],
        "vcpus": system["CPUCount"],
        "memory_mb": system["MemorySize"],
        "network": _utm_network(config["Network"]),
    }
    for key, value in actual.items():
        expected = getattr(profile, key)
        if value != expected:
            errors.append(f"UTM {key} differs: expected {expected}, found {value}")
    return errors


def _ubuntu_version(value):
    if type(value) is str:
        match = re.fullmatch(r"(?:ubuntu\s+)?(\d{2})\.(\d{2})(?:\s+lts)?", value.strip(), re.I)
        if match:
            return int(match[1]), int(match[2])
    return None


def check_requirements(profile: QemuProfile, disk_bytes: int, spec: EnvironmentSpecification,
                       *, ubuntu_release: str | None = None) -> list[str]:
    """Only the isolated lab has a pinned Ubuntu release. Disk metadata cannot attest one."""
    errors = []
    os_req, hw = spec.os_requirements, spec.hardware_profile
    if os_req.family != OSFamily.UNKNOWN and os_req.family.value != profile.os_family:
        errors.append(f"Spec requires {os_req.family.value}, profile declares {profile.os_family}")
    if os_req.architecture not in (Architecture.UNKNOWN, Architecture.ARM64):
        errors.append(f"Spec requires {os_req.architecture.value}, HVF profile is arm64")
    release = _ubuntu_version(ubuntu_release) if profile.os_family == "linux" else None
    if os_req.specific_versions and (not release or not all(
        type(v) is str and (v.strip().lower() == "ubuntu" or _ubuntu_version(v) == release)
        for v in os_req.specific_versions
    )):
        errors.append("Cannot satisfy OS specific_versions with this guest release")
    for key, value in (("min_version", os_req.min_version), ("max_version", os_req.max_version)):
        if value is not None:
            bound = _ubuntu_version(value)
            if not release or not bound or (release < bound if key == "min_version" else release > bound):
                errors.append(f"Cannot satisfy OS {key} with this guest release")
    for key, value in (("os_requirements.language", os_req.language),
                       ("os_requirements.required_features", os_req.required_features),
                       ("hardware_profile.cpu_features", hw.cpu_features),
                       ("required_permissions", spec.required_permissions)):
        if value:
            errors.append(f"Cannot satisfy Task1 {key} with this profile")
    for index, item in enumerate(spec.constraint_coverage):
        if item.status == "unsupported":
            errors.append(f"Unsupported required Task1 conclusion at constraint_coverage[{index}]")
    for name, minimum, available in (
        ("min_memory_mb", hw.min_memory_mb, profile.memory_mb),
        ("min_disk_mb", hw.min_disk_mb, disk_bytes // 2**20),
    ):
        if minimum is not None:
            _positive(name, minimum)
            if minimum > available:
                errors.append(f"Spec {name}={minimum} exceeds available {available} MiB")
    if hw.requires_gpu:
        errors.append("Spec requires GPU support, which this profile does not provide")
    if type(hw.requires_temporary_storage) is not bool:
        errors.append("Spec requires_temporary_storage must be a boolean")
    needs_net = spec.network_constraints.requires_internet
    if type(needs_net) is not bool:
        errors.append("Spec requires_internet must be a boolean")
    elif needs_net and profile.network.mode == "none":
        errors.append("Spec requires internet but network.mode=none")
    return errors


def check_profile(path: Path, spec: EnvironmentSpecification | None = None,
                  require_offline: bool = False) -> dict:
    profile = QemuProfile.load(path)
    errors, warnings = [], []
    if profile.utm_bundle:
        bundle = path.parent / Path(profile.utm_bundle).expanduser()
        errors.extend(check_utm(bundle, profile))
        image_path = bundle / "Data" / profile.image
    else:
        image_path = path.parent / Path(profile.image).expanduser()

    host = inspect_host()
    if not host["hvf"] or "hvf" not in host["accelerators"]:
        errors.append("HVF must be supported by both macOS and qemu-system-aarch64")
    if not host["logical_cpus"] or profile.vcpus > host["logical_cpus"]:
        errors.append(f"Requested {profile.vcpus} vCPUs, host has {host['logical_cpus']} logical CPUs")
    if profile.memory_mb > host["memory_mb"]:
        errors.append(f"Requested {profile.memory_mb} MiB, host has {host['memory_mb']} MiB")

    image = inspect_image(image_path)
    if image["format"] != profile.image_format:
        errors.append(f"Expected {profile.image_format} image, found {image['format']}")
    if profile.disk_gib and profile.disk_gib * 2**30 != image["virtual_bytes"]:
        errors.append(f"Expected {profile.disk_gib} GiB disk, found {image['virtual_bytes'] / 2**30:g} GiB")

    net = profile.network
    if net.mode != "none":
        if net.mode not in host["netdevs"]:
            errors.append(f"QEMU lacks the {net.mode} network backend")
        if require_offline:
            errors.append("--require-offline requires network.mode=none and no UTM network card")
        if not net.isolate_from_host:
            warnings.append("User networking is enabled and guest-to-host isolation is off")
        if any(not f.host_address or not ip_address(f.host_address).is_loopback for f in net.forwards):
            warnings.append("A forwarded port is not restricted to a loopback address")

    if spec:
        errors.extend(check_requirements(profile, image["virtual_bytes"], spec))
    return {
        "valid": not errors, "errors": errors, "warnings": warnings,
        "profile": asdict(profile), "host": host, "image": image,
    }
