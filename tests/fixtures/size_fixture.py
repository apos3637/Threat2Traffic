"""Plan-only test plugin. No provider, network, machine, provisioner or external process."""

from Task2.iac.adapter import PlatformAdapter
from Task2.iac.artifacts import require, same_json


class SizeAdapter(PlatformAdapter[int]):
    name = "size-fixture"
    design_prompt = "Select an integer slots from 1 through limit. Return only slots. "
    terraform_prompt = (
        "Declare only variable slots of type number and output selected with value "
        "${var.slots} in a Terraform JSON object. "
    )
    supports_replay = True

    def load_profile(self, path):
        return int(path.read_text())

    def build_inputs(self, profile, analysis):
        require(0 < profile <= 16, "Invalid limit")
        return {"limit": profile, "observed_protocols": len(analysis.spec.network_constraints.protocols)}

    def check_design(self, design, inputs):
        require(set(design) == {"slots"} and type(design["slots"]) is int
                and 1 <= design["slots"] <= inputs["limit"], "Invalid slot count")

    def parameters(self, design, inputs):
        return {"slots": design["slots"]}

    def validate_iac(self, doc, design, inputs):
        require(doc == {"variable": {"slots": {"type": "number"}},
                        "output": {"selected": {"value": "${var.slots}"}}}, "Unexpected document")
        return {"selected": design["slots"]}

    def check_plan(self, plan, resolved):
        planned = plan["planned_values"]
        require(not planned.get("root_module", {}).get("resources"), "Unexpected resources")
        require(same_json(planned["outputs"]["selected"]["value"], resolved["selected"]),
                "Unexpected selection")
