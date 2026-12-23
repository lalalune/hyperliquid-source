"""Registration input for tools/register_census_delta.py. Count the early build once."""
from hashlib import sha256

WINDOW_PREFIX = "node115-fp-ad-range-endpoints-"
PACKET = "research/work-items/RE-010-i3924-range-endpoints/"


def build_delta(records, bodies_sha, census_sha):
    exact, control = records
    target = sha256(bytes.fromhex(exact["native"])).hexdigest()
    if (exact["va"], exact["end"], exact["raw"], control["raw"]) != (
        0x4200D90, 0x4200E89, 249, 242
    ) or target != bodies_sha or exact["linked"] != exact["native"]:
        raise ValueError("range extent or comparison changed")
    body, evidence = PACKET + "bodies.bin", PACKET + "census.json"
    return {
        "evidence_sha256": {body: bodies_sha, evidence: census_sha},
        "windows": [{
            "id": WINDOW_PREFIX + "4200d90",
            "label": "Special address family range predicate 0x4200d90",
            "component": "action-dispatch",
            "target": "node115",
            "start": exact["va"],
            "end": exact["end"],
            "target_body_sha256": target,
            "boundary_basis": "Complete #115 FDE and tail jump at 0x42009bd. Rust 1.95.0 "
                              "linked text with six PC32 table cells and memcmp import checked.",
            "source_kind": "first-party clean-room rebuild",
            "source": {"path": body, "encoding": "binary", "offset": 0,
                       "length": 249, "body_sha256": bodies_sha},
            "evidence": evidence,
        }],
    }
