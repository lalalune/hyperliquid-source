"""Register the unplaced IndexMap dependency once under vendored-crates."""
from hashlib import sha256

WINDOW_PREFIX = "node115-i3924-indexmap-label-"
PACKET = "research/work-items/RE-010-i3924-label-insert/"


def build_delta(records, bodies_sha, census_sha):
    r, = records
    if ((r["start"], r["end"]) != (0x26F7950, 0x26F7D31)
            or len(r["relocations"]) != 18 or r["raw"] != 923
            or sha256(bytes.fromhex(r["object"])).hexdigest() != bodies_sha):
        raise ValueError("vacant insertion comparison")
    body, census = PACKET + "bodies.bin", PACKET + "census.json"
    return {
        "evidence_sha256": {body: bodies_sha, census: census_sha},
        "windows": [{
            "id": WINDOW_PREFIX + "26f7950",
            "label": "IndexMap VacantEntry insertion for central deployer label at 0x26f7950",
            "component": "foundation",
            "dependency": "vendored-crates",
            "target": "node115",
            "start": r["start"],
            "end": r["end"],
            "target_body_sha256": sha256(bytes.fromhex(r["native"])).hexdigest(),
            "boundary_basis": "Complete #115 FDE, direct call at 0x2c559f1, rustc 1.95.0 FUNC "
                              "with 18 checked RELA fields, CIE, FDE and LSDA.",
            "source_kind": "Rust IndexMap 2.10.0 and hashbrown 0.15.2",
            "source": {"path": body, "encoding": "binary", "offset": 0,
                       "length": 993, "body_sha256": bodies_sha},
            "evidence": census,
            "relocations": {"path": census, "pointer": ["records", 0, "relocations"]},
        }],
    }
