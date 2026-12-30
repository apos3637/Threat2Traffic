"""Read Task1 environment specifications for every IaC platform."""

import json
from datetime import datetime
from pathlib import Path


def load_spec_from_file(filepath: Path):
    """Load an EnvironmentSpecification from a JSON file."""
    from Task1.spec_extractor.models import (
        EnvironmentSpecification,
        ConstraintCoverage,
        OSRequirement,
        SoftwareDependency,
        NetworkConstraint,
        NetworkEndpoint,
        HardwareProfile,
        MITREMapping,
        ThreatProfile,
        AttackChainStep,
        OSFamily,
        Architecture,
        NetworkProtocol,
        ThreatCategory,
    )

    with open(filepath, encoding="utf-8") as f:
        data = json.load(f)

    os_data = data.get("os_requirements", {})
    os_requirements = OSRequirement(
        family=OSFamily(os_data.get("family", "unknown")),
        min_version=os_data.get("min_version"),
        max_version=os_data.get("max_version"),
        specific_versions=os_data.get("specific_versions", []),
        architecture=Architecture(os_data.get("architecture", "unknown")),
        language=os_data.get("language"),
        required_features=os_data.get("required_features", []),
        confidence=os_data.get("confidence", 0.0),
    )

    software_dependencies = []
    for dep_data in data.get("software_dependencies", []):
        software_dependencies.append(SoftwareDependency(
            name=dep_data.get("name", ""),
            type=dep_data.get("type", ""),
            version_constraint=dep_data.get("version_constraint"),
            required=dep_data.get("required", True),
            purpose=dep_data.get("purpose"),
            confidence=dep_data.get("confidence", 0.0),
        ))

    net_data = data.get("network_constraints", {})
    endpoints = []
    for ep_data in net_data.get("endpoints", []):
        endpoints.append(NetworkEndpoint(
            type=ep_data.get("type", ""),
            value=ep_data.get("value", ""),
            port=ep_data.get("port"),
            protocol=NetworkProtocol(ep_data.get("protocol", "tcp")),
            purpose=ep_data.get("purpose"),
        ))

    if "required_protocols" in net_data and type(net_data["required_protocols"]) is not list:
        raise ValueError("required_protocols must be a list")
    network_constraints = NetworkConstraint(
        requires_internet=net_data.get("requires_internet", True),
        protocols=[NetworkProtocol(p) for p in net_data.get("protocols", [])],
        required_protocols=([NetworkProtocol(p) for p in net_data["required_protocols"]]
                            if "required_protocols" in net_data else None),
        ports=net_data.get("ports", []),
        domains=net_data.get("domains", []),
        ip_addresses=net_data.get("ip_addresses", []),
        endpoints=endpoints,
        dns_servers=net_data.get("dns_servers", []),
        uses_tor=net_data.get("uses_tor", False),
        uses_proxy=net_data.get("uses_proxy", False),
        confidence=net_data.get("confidence", 0.0),
    )

    hw_data = data.get("hardware_profile", {})
    if type(hw_data.get("requires_temporary_storage", False)) is not bool:
        raise ValueError("requires_temporary_storage must be a boolean")
    hardware_profile = HardwareProfile(
        min_memory_mb=hw_data.get("min_memory_mb"),
        min_disk_mb=hw_data.get("min_disk_mb"),
        cpu_features=hw_data.get("cpu_features", []),
        requires_gpu=hw_data.get("requires_gpu", False),
        vm_detection=hw_data.get("vm_detection", False),
        sandbox_detection=hw_data.get("sandbox_detection", False),
        requires_temporary_storage=hw_data.get("requires_temporary_storage", False),
        confidence=hw_data.get("confidence", 0.0),
    )

    mitre_mapping = []
    for mitre_data in data.get("mitre_mapping", []):
        mitre_mapping.append(MITREMapping(
            technique_id=mitre_data.get("technique_id", ""),
            technique_name=mitre_data.get("technique_name", ""),
            tactic=mitre_data.get("tactic", ""),
            description=mitre_data.get("description"),
            evidence=mitre_data.get("evidence", []),
            confidence=mitre_data.get("confidence", 0.0),
        ))

    threat_profile = None
    threat_data = data.get("threat_profile")
    if threat_data:
        threat_profile = ThreatProfile(
            primary_category=ThreatCategory(threat_data.get("primary_category", "unknown")),
            secondary_categories=[ThreatCategory(c) for c in threat_data.get("secondary_categories", [])],
            family_name=threat_data.get("family_name"),
            variant=threat_data.get("variant"),
            aliases=threat_data.get("aliases", []),
            severity=threat_data.get("severity", 0.0),
            capabilities=threat_data.get("capabilities", []),
            target_sectors=threat_data.get("target_sectors", []),
            attribution=threat_data.get("attribution"),
            first_seen=threat_data.get("first_seen"),
            confidence=threat_data.get("confidence", 0.0),
        )

    attack_chain = []
    for step_data in data.get("attack_chain", []):
        attack_chain.append(AttackChainStep(
            order=step_data.get("order", 0),
            phase=step_data.get("phase", ""),
            action=step_data.get("action", ""),
            technique_id=step_data.get("technique_id"),
            artifacts=step_data.get("artifacts", []),
            network_activity=step_data.get("network_activity", []),
        ))

    metadata = data.get("metadata", {})
    created_at = metadata.get("created_at")
    permissions = data.get("required_permissions", [])
    if type(permissions) is not list or any(type(p) is not str or not p.strip() for p in permissions):
        raise ValueError("required_permissions must be a list of nonempty strings")

    return EnvironmentSpecification(
        sample_hash=data.get("sample_hash", ""),
        os_requirements=os_requirements,
        software_dependencies=software_dependencies,
        network_constraints=network_constraints,
        hardware_profile=hardware_profile,
        required_permissions=permissions,
        constraint_coverage=[ConstraintCoverage(**item) for item in data.get("constraint_coverage", [])],
        mitre_mapping=mitre_mapping,
        threat_profile=threat_profile,
        attack_chain=attack_chain,
        grounded_extension_size=metadata.get("grounded_extension_size", 0),
        deliberation_rounds=metadata.get("deliberation_rounds", 0),
        total_hypotheses=metadata.get("total_hypotheses", 0),
        conflicts_resolved=metadata.get("conflicts_resolved", 0),
        created_at=datetime.fromisoformat(created_at) if created_at else datetime.now(),
        analysis_duration_seconds=metadata.get("analysis_duration_seconds", 0.0),
    )
