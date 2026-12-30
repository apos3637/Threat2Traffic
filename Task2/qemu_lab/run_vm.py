"""Fixed local-exec entry point. Only the preflighted Terraform graph is executed."""

import base64
import hashlib
import json
import os
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

IMAGE = "ubuntu-24.04-minimal-cloudimg-arm64.img"
SHA256 = "7796da5675bf13d2a9b7308b51b655433c4d405b5740994c75bab60ecb72b200"


def base_image():
    for directory in Path.cwd().parents:
        path = directory / ".tools" / IMAGE
        if path.is_file():
            with path.open("rb") as file:
                if hashlib.file_digest(file, "sha256").hexdigest() != SHA256:
                    raise ValueError(f"Unexpected Ubuntu image checksum: {path}")
            return path
    raise FileNotFoundError(f"Missing .tools/{IMAGE} in project root")


def adapters(slots):
    """One independent QEMU hub per declared link, client and peer only."""
    for slot in slots:
        for index, role in enumerate(("client", "peer"), 1):
            yield slot, f"{role}{slot}", f"52:54:00:70:{slot:02x}:{index:02x}"


def net_args(slots):
    args = []
    for slot, label, mac in adapters(slots):
        args.extend(["-netdev", f"hubport,id={label},hubid={slot}",
                     "-device", f"virtio-net-pci,netdev={label},mac={mac}"])
        if label.startswith("client"):
            args.extend(["-object", f"filter-dump,id=trace{slot},netdev={label},file=link-{slot}.pcap"])
    return args


def make_seed(temp, graph, slots, artifacts):
    seed = temp / "seed"
    seed.mkdir()
    (seed / "meta-data").write_text("instance-id: training-lab\nlocal-hostname: lab\n")
    ports = {
        name: {"match": {"macaddress": mac}, "optional": True, "dhcp4": False,
               "dhcp6": False, "link-local": []}
        for _, name, mac in adapters(slots)
    }
    (seed / "network-config").write_text(json.dumps({"version": 2, "ethernets": ports}))
    files = {"graph.json": json.dumps(graph).encode()}
    for name, digest in artifacts.items():
        if name == "probe.py" or name.endswith(".whl"):
            data = Path(name).read_bytes()
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError("Guest file changed after validation")
            files[name] = data
    config = {
        "users": [],
        "write_files": [
            {"path": "/opt/lab/" + name, "encoding": "b64", "content": base64.b64encode(data).decode()}
            for name, data in files.items()
        ],
        "runcmd": [["python3", "-I", "-u", "/opt/lab/probe.py"]],
        "power_state": {"mode": "poweroff", "delay": "now", "timeout": 30},
    }
    (seed / "user-data").write_text("#cloud-config\n" + json.dumps(config) + "\n")
    subprocess.run(["hdiutil", "makehybrid", "-quiet", "-iso", "-joliet",
                    "-default-volume-name", "cidata", "-o", temp / "seed.iso", seed], check=True)


def run(graph):
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        raise RuntimeError("The training lab requires native Apple Silicon macOS")
    approval = json.loads(Path("approved.json").read_text())
    if graph != approval["resources"]:
        raise ValueError("Terraform supplied an unexpected resource graph")
    for filename, digest in approval["artifacts"].items():
        if hashlib.sha256(Path(filename).read_bytes()).hexdigest() != digest:
            raise ValueError("Lab artifacts have changed. Regenerate the plan.")
    if Path("serial.log").exists() or any(Path.cwd().glob("*.pcap")):
        raise ValueError("Refusing to overwrite capture evidence. Use a new run directory.")
    machine, = [v for v in graph.values() if v["kind"] == "machine"]
    slots = sorted(v["slot"] for v in graph.values() if v["kind"] == "link")
    memory_mb = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") // 2**20
    if not 0 < machine["vcpus"] <= (os.cpu_count() or 0) or not 0 < machine["memory_mb"] < memory_mb:
        raise ValueError("VM CPU or memory request exceeds the host budget")
    qemu = shutil.which("qemu-system-aarch64")
    if not qemu or not shutil.which("mergecap"):
        raise FileNotFoundError("qemu-system-aarch64 and Wireshark mergecap are required")
    firmware = Path(qemu).resolve().parents[1] / "share/qemu"
    image = base_image()
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as workspace:
        temp = Path(workspace)
        make_seed(temp, graph, slots, approval["artifacts"])
        shutil.copyfile(firmware / "edk2-arm-vars.fd", temp / "vars.fd")
        (temp / "code.fd").symlink_to(firmware / "edk2-aarch64-code.fd")
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2",
                        "-b", image, "disk.qcow2", f"{machine['disk_gib']}G"], cwd=temp, check=True)
        args = [
            qemu, "-nodefaults", "-no-reboot", "-display", "none", "-monitor", "none",
            "-machine", "virt", "-accel", "hvf", "-cpu", "host",
            "-smp", str(machine["vcpus"]), "-m", str(machine["memory_mb"]),
            "-drive", "if=pflash,unit=0,format=raw,readonly=on,file=code.fd",
            "-drive", "if=pflash,unit=1,format=raw,file=vars.fd",
            "-drive", "if=virtio,format=qcow2,file=disk.qcow2",
            "-drive", "if=virtio,format=raw,readonly=on,file=seed.iso",
            "-serial", "file:serial.log", *net_args(slots),
        ]
        Path("runtime.json").write_text(json.dumps({
            "image_sha256": SHA256, "network_arguments": net_args(slots),
            "machine": machine, "hub_count": len(slots), "nic_count": 2 * len(slots),
        }, indent=2) + "\n")
        try:
            subprocess.run(args, cwd=temp, check=True, timeout=180)
        finally:
            for name in ["serial.log", *(f"link-{s}.pcap" for s in slots)]:
                if (temp / name).is_file():
                    (temp / name).replace(name)
        log = Path("serial.log").read_text(errors="replace")
        if "LAB_COMPLETED" not in log or "Power down" not in log:
            raise RuntimeError("Guest did not finish normally. See serial.log")
        captures = [f"link-{s}.pcap" for s in slots]
        if any(Path(name).stat().st_size <= 24 for name in captures):
            raise RuntimeError("An internal segment had no captured traffic")
        subprocess.run(["mergecap", "-F", "pcap", "-w", "traffic.pcap", *captures], check=True, timeout=15)
        print(f"Guest completed. Captured {len(slots)} isolated links.")


if __name__ == "__main__":
    run(json.loads(os.environ["LAB_CONFIG"]))
