"""Extract an auditable EnvironmentSpecification from accepted conclusions."""

import re

from ..evidence_graph.graph import EvidenceGraph
from ..evidence_graph.models import ConstraintCategory as Category, EvidenceNode
from ..utils.logger import get_logger
from .models import (
    Architecture, ConstraintCoverage, EnvironmentSpecification, NetworkConstraint,
    NetworkEndpoint, NetworkProtocol, OSFamily, OSRequirement, SoftwareDependency,
)

logger = get_logger("specification_extractor")

_OS = {Category.OS_VERSION, Category.OS_ARCHITECTURE, Category.OS_LANGUAGE}
_NETWORK = {Category.NETWORK_PROTOCOL, Category.NETWORK_PORT, Category.NETWORK_DOMAIN, Category.NETWORK_IP}
_HARDWARE = {Category.HARDWARE_CPU, Category.HARDWARE_MEMORY, Category.HARDWARE_DISK, Category.ANTI_ANALYSIS}
_RUNTIME_NAMES = (
    (r"(?:\.net\b|\bdotnet\b)(?:\s+framework)?", ".NET Framework"),
    (r"\bpython(?=\b|\d)", "Python"),
    (r"\bjava\b(?:\s+runtime)?", "Java Runtime"),
    (r"\bnode(?:\.js)?\b", "Node.js"),
    (r"\bpowershell\b", "PowerShell"),
    (r"\bvisual c\+\+(?:\s+runtime)?", "Visual C++ Runtime"),
    (r"\bvcredist\b", "Visual C++ Redistributable"),
)
_VERSION = re.compile(
    r"""["']?\s*\(?\s*(?:version\s*)?([<>!=~]=?|at least|at most)?\s*v?(\d+(?:\.\d+)*\+?)(?!\w|\.\d)""", re.I
)
_MANDATORY = re.compile(r"\b(?:require[ds]?|must|mandatory|need(?:s|ed)?)\b|必须|必需|需要|要求", re.I)
_NEGATED = re.compile(r"(?:\bnot\b|n't)\s+(?:require[ds]?|mandatory|need(?:s|ed)?)\b|不(?:需要|要求|必需)", re.I)
_INTERNET = re.compile(r"\binternet\b|互联网|外网", re.I)
_PROXY = re.compile(r"\bprox(?:y|ies)\b|代理", re.I)
_PROTOCOL_LIST = re.compile(r"[,;&、，]|/(?!\d)|\band\b", re.I)
_QUOTED_PACKAGE = re.compile(r"""(["'])([\w.+-]+)\1""")


def _required(node: EvidenceNode) -> bool:
    """An observed protocol or file write alone does not mandate a service or disk."""
    if "required" in node.metadata:
        if type(node.metadata["required"]) is not bool:
            raise ValueError("Conclusion required must be a boolean")
        return node.metadata["required"]
    if node.category in (Category.NETWORK_PROTOCOL, Category.FILE_SYSTEM, Category.ANTI_ANALYSIS):
        return bool(_MANDATORY.search(_NEGATED.sub("", node.content)))
    return True


def _dependency_version(text: str) -> str | None:
    match = _VERSION.match(text)
    if match:
        operator = (match[1] or "").lower()
        return {"at least": ">=", "at most": "<="}.get(operator, operator) + match[2]
    return None


def _dependencies(text: str):
    """Associate each version only with the adjacent dependency."""
    found = False
    # Keep quoted package IDs intact, even when they contain a runtime name.
    quoted = [token for token in _QUOTED_PACKAGE.finditer(text)
              if not re.fullmatch(r"python\d+(?:\.\d+)*", token[2], re.I)]
    for match in quoted:
        name = match[2]
        kind = "software"
        for pattern, runtime in _RUNTIME_NAMES:
            if re.fullmatch(pattern, name, re.I):
                name, kind = runtime, "runtime"
                break
        yield name, kind, _dependency_version(text[match.end():])
        found = True
    for pattern, runtime in _RUNTIME_NAMES:
        for match in re.finditer(pattern, text, re.I):
            if any(token.start() < match.start() < token.end() for token in quoted):
                continue
            name = runtime
            suffix = text[match.end():]
            # The unversioned package identifier python3 is already supported.
            if name == "Python" and re.match(r"3\b(?!\.\d)", suffix):
                name, suffix = "python3", suffix[1:]
            yield name, "runtime", _dependency_version(suffix)
            found = True
    if not found:
        match = re.search(r"""["']([^"']+)["']""", text) or re.search(r"\brequires?\s+([\w.+-]+)", text, re.I)
        if match:
            yield match[1], "software", _dependency_version(text[match.end():])


class SpecificationExtractor:
    """Map accepted constraints and retain every conclusion that cannot be mapped."""

    def extract(
        self,
        graph: EvidenceGraph,
        sample_hash: str,
        deliberation_rounds: int = 0,
        conflicts_resolved: int = 0,
    ) -> EnvironmentSpecification:
        conclusions = sorted(graph.get_conclusions(), key=lambda node: node.id)
        logger.info(f"Extracting specification from {len(conclusions)} conclusions")
        spec = EnvironmentSpecification(
            sample_hash=sample_hash,
            os_requirements=OSRequirement(OSFamily.UNKNOWN),
            network_constraints=NetworkConstraint(requires_internet=False, required_protocols=[]),
            grounded_extension_size=len(conclusions),
            deliberation_rounds=deliberation_rounds,
            total_hypotheses=len(graph.get_hypotheses()),
            conflicts_resolved=conflicts_resolved,
        )
        for node in conclusions:
            required = _required(node)
            field = self._map(node, spec, required)
            status = ("mapped" if field else "unsupported") if required else "advisory"
            spec.constraint_coverage.append(ConstraintCoverage(
                conclusion_id=node.id, category=node.category.value if node.category else "unknown",
                status=status, field=field, detail=None if field else node.content,
            ))

        os_req, net = spec.os_requirements, spec.network_constraints
        os_req.required_features = sorted(set(os_req.required_features))
        os_req.specific_versions = sorted(set(os_req.specific_versions))
        spec.required_permissions = sorted(set(spec.required_permissions))
        net.protocols = sorted(set(net.protocols), key=lambda p: p.value)
        net.required_protocols = sorted(set(net.required_protocols), key=lambda p: p.value)
        net.ports = sorted(set(net.ports))
        net.domains = sorted(set(net.domains))
        net.ip_addresses = sorted(set(net.ip_addresses))
        for component, categories in ((os_req, _OS), (net, _NETWORK), (spec.hardware_profile, _HARDWARE)):
            scores = [node.confidence for node in conclusions if node.category in categories]
            if scores:
                component.confidence = sum(scores) / len(scores)
        return spec

    def _map(self, node: EvidenceNode, spec: EnvironmentSpecification, required: bool) -> str | None:
        category, text = node.category, node.content
        if category == Category.NETWORK_PROTOCOL:
            net = spec.network_constraints
            # A local protocol cannot stand in for an explicit connectivity
            # requirement. Keep unrecognized list members in the coverage log.
            if required and re.search(r"\bor\b", text, re.I):
                return None  # The schema can only require a conjunction.
            protocols, connectivity = [], None
            for part in _PROTOCOL_LIST.split(text):
                if not part.strip():
                    continue
                members = [p for p in NetworkProtocol if re.search(r"\b" + p.value + r"\b", part, re.I)]
                if required:
                    internet, proxy = bool(_INTERNET.search(part)), bool(_PROXY.search(part))
                    if not (members or internet or proxy):
                        return None
                    if internet:
                        net.requires_internet = True
                        connectivity = "network_constraints.requires_internet"
                    if proxy:
                        net.uses_proxy = True
                        connectivity = "network_constraints.uses_proxy"
                protocols.extend(members)
            if not protocols:
                return connectivity
            net.protocols.extend(protocols)
            net.uses_tor |= NetworkProtocol.TOR in protocols
            if required:
                net.required_protocols.extend(protocols)
                return "network_constraints.required_protocols"
            return "network_constraints.protocols"

        if category in (Category.SOFTWARE_DEPENDENCY, Category.RUNTIME_DEPENDENCY):
            dependencies = list(_dependencies(text))
            for name, kind, version in dependencies:
                if not any((d.name, d.version_constraint, d.required) == (name, version, required)
                           for d in spec.software_dependencies):
                    spec.software_dependencies.append(SoftwareDependency(
                        name=name, type=kind, version_constraint=version, required=required,
                        purpose=text, confidence=node.confidence,
                    ))
            return "software_dependencies" if dependencies else None

        if category == Category.ANTI_ANALYSIS:
            hw = spec.hardware_profile
            hw.vm_detection |= bool(re.search(r"\bvm\b|virtual", text, re.I))
            hw.sandbox_detection |= "sandbox" in text.lower()
            return None if required else "hardware_profile"
        if not required:
            return None
        if category in _OS:
            return self._os(node, spec.os_requirements)
        if category in _NETWORK:
            return self._network(node, spec.network_constraints)
        if category == Category.PERMISSION:
            permission = "administrator" if re.search(r"\badmin(?:istrator|istrative)?\b|管理员", text, re.I) else text
            spec.required_permissions.append(permission)
            return "required_permissions"
        if category == Category.HARDWARE_CPU:
            spec.hardware_profile.cpu_features.append(text)
            return "hardware_profile.cpu_features"
        if category in (Category.HARDWARE_MEMORY, Category.HARDWARE_DISK):
            match = re.search(r"(?<![\d.])(\d+)\s*([mg])i?b\b", text, re.I)
            if not match:
                return None
            minimum = int(match[1]) * (1024 if match[2].lower() == "g" else 1)
            hw = spec.hardware_profile
            if category == Category.HARDWARE_MEMORY:
                hw.min_memory_mb = max(hw.min_memory_mb or 0, minimum)
                return "hardware_profile.min_memory_mb"
            hw.min_disk_mb = max(hw.min_disk_mb or 0, minimum)
            return "hardware_profile.min_disk_mb"
        if category == Category.FILE_SYSTEM:
            # Specific paths, sizes and persistent storage cannot be represented by this flag.
            if (re.search(r"\b(?:temp(?:orary)?|scratch)\b|临时", text, re.I)
                    and not re.search(r"[/\\]|\d\s*(?:[kmgt]i?b|bytes?)\b", text, re.I)):
                spec.hardware_profile.requires_temporary_storage = True
                return "hardware_profile.requires_temporary_storage"
        return None

    @staticmethod
    def _os(node: EvidenceNode, req: OSRequirement) -> str | None:
        text = node.content.lower()
        if node.category == Category.OS_ARCHITECTURE:
            for pattern, arch in ((r"arm64|aarch64", Architecture.ARM64), (r"\barm\b", Architecture.ARM),
                                  (r"x64|x86[_-]64|amd64|64-bit", Architecture.X64),
                                  (r"x86|32-bit", Architecture.X86)):
                if re.search(pattern, text):
                    if req.architecture not in (Architecture.UNKNOWN, arch):
                        return None
                    req.architecture = arch
                    return "os_requirements.architecture"
            return None
        if node.category == Category.OS_LANGUAGE:
            for pattern, language in (("english|en-", "en-US"), ("chinese|zh-", "zh-CN"), ("russian|ru-", "ru-RU")):
                if re.search(pattern, text):
                    if req.language not in (None, language):
                        return None
                    req.language = language
                    return "os_requirements.language"
            return None

        for feature in ("powershell", "wmi"):
            if feature in text:
                req.required_features.append(feature)
        if "dotnet" in text or ".net" in text:
            req.required_features.append(".NET Framework")
        versions = []
        distros = re.findall(r"\b(ubuntu|debian|centos|rhel|fedora)\b"
                             r"(?:\s+(?:linux\s+)?(?:version\s+)?v?(\d+(?:\.\d+)*))?", text)
        if "windows" in text:
            family = OSFamily.WINDOWS
            versions = ["Windows " + v for v in re.findall(
                r"\bwindows\s+(?:version\s+)?((?:server\s+)?\d+(?:\.\d+)*)", text)]
        elif "linux" in text or distros:
            family = OSFamily.LINUX
            versions = [f"{name.capitalize()} {version}".strip() for name, version in distros]
            # Do not collapse a numeric kernel or an unparsed release condition to generic Linux.
            if re.search(r"\d+\.\d+", text) and not any(version for _, version in distros):
                if req.family == OSFamily.UNKNOWN:
                    req.family = family
                return None
        elif "macos" in text or "mac os" in text:
            family = OSFamily.MACOS
        elif "android" in text:
            family = OSFamily.ANDROID
        elif re.search(r"\bios\b", text):
            family = OSFamily.IOS
        else:
            return None
        if req.family not in (OSFamily.UNKNOWN, family):
            return None
        req.family = family
        req.specific_versions.extend(versions)
        return "os_requirements.specific_versions" if versions else "os_requirements.family"

    @staticmethod
    def _network(node: EvidenceNode, net: NetworkConstraint) -> str | None:
        if node.category == Category.NETWORK_PORT:
            ports = [int(port) for port in re.findall(r"\b\d{1,5}\b", node.content)]
            if not ports or not all(1 <= port <= 65535 for port in ports):
                return None
            net.ports.extend(ports)
            return "network_constraints.ports"

        if node.category == Category.NETWORK_DOMAIN:
            kind = "domain"
            values = re.findall(r"(?:[a-zA-Z0-9][-a-zA-Z0-9]*\.)+[a-zA-Z]{2,}", node.content)
            net.domains.extend(values)
        else:
            kind = "ip"
            values = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", node.content)
            net.ip_addresses.extend(values)
        if not values:
            return None
        purpose = "c2" if re.search(r"c2|command", node.content, re.I) else None
        net.endpoints.extend(NetworkEndpoint(type=kind, value=value, purpose=purpose) for value in values)
        net.requires_internet = True
        return "network_constraints.endpoints"
