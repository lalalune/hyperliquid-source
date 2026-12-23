"""Register only the linked predicate, leaving the rust-alloc iterator alone."""
from hashlib import sha256

WINDOW_PREFIX = "node115-fp-dexreg-label-search-"
PACKET = "research/work-items/RE-010-i3924-label-search/"


def build_delta(records, bodies_sha, census_sha):
    r, tree = records
    if (r["start"] != 0x37C1A00 or r["end"] != 0x37C1B51
            or tree["start"] != 0x37C4200 or len(r["relocations"]) != 3
            or r["linked"] != r["native"]
            or sha256(bytes.fromhex(r["linked"])).hexdigest() != bodies_sha):
        raise ValueError("search link")
    body, census = PACKET + "bodies.bin", PACKET + "census.json"
    return {
        "evidence_sha256": {body: bodies_sha, census: census_sha},
        "windows": [{
            "id": WINDOW_PREFIX + "37c1a00",
            "label": "DEX registry deployer name search over ring and tree 0x37c1a00",
            "component": "dex-registry",
            "target": "node115",
            "start": r["start"],
            "end": r["end"],
            "target_body_sha256": bodies_sha,
            "boundary_basis": "Complete #115 FDE, 0x446aa97 caller, rustc 1.95.0 "
                              "FUNC and rust-lld .find, with both bcmp references and tree next.",
            "source_kind": "first-party clean-room rebuild",
            "source": {"path": body, "encoding": "binary", "offset": 0,
                       "length": 337, "body_sha256": bodies_sha},
            "evidence": census,
        }],
    }
