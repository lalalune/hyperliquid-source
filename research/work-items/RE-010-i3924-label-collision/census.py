"""Register only the unplaced DEX validator, keeping its callees with their owners."""
from hashlib import sha256

WINDOW_PREFIX = "node115-i3924-label-collision-"
PACKET = "research/work-items/RE-010-i3924-label-collision/"


def build_delta(records, bodies_sha, census_sha):
    r, search, tree = records
    if ((r["start"], r["end"]) != (0x446A8E0, 0x446AB09)
            or (search["start"], tree["start"]) != (0x37C1A00, 0x37C4200)
            or [rel["offset"] for rel in r["relocations"]] != [41, 57, 85, 218, 440, 497]
            or r["raw"] != 530 or r["linked_equal"] != 551
            or sha256(bytes.fromhex(r["object"])).hexdigest() != bodies_sha):
        raise ValueError("validator comparison")
    body, census = PACKET + "bodies.bin", PACKET + "census.json"
    return {
        "evidence_sha256": {body: bodies_sha, census: census_sha},
        "windows": [{
            "id": WINDOW_PREFIX + "446a8e0",
            "label": "Deployer name collision check with ring and tree iterator at 0x446a8e0",
            "component": "dex-registry",
            "target": "node115",
            "start": r["start"],
            "end": r["end"],
            "target_body_sha256": sha256(bytes.fromhex(r["native"])).hexdigest(),
            "boundary_basis": "Complete #115 FDE, three calls via 0x64e7d18, rustc 1.95.0 "
                              "FUNC, six checked RELA fields and placed CIE and FDE.",
            "source_kind": "first-party clean-room rebuild",
            "source": {"path": body, "encoding": "binary", "offset": 0,
                       "length": 553, "body_sha256": bodies_sha},
            "evidence": census,
            "relocations": {"path": census, "pointer": ["records", 0, "relocations"]},
        }],
    }
