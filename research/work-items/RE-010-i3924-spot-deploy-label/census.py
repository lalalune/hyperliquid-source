"""Delta for the DEX registry helper reached from central spot_deploy."""
from hashlib import sha256

WINDOW_PREFIX = "node115-fp-dexreg-central-label-"
PACKET = "research/work-items/RE-010-i3924-spot-deploy-label/"


def build_delta(records, bodies_sha, census_sha):
    r, = records
    if ((r["start"], r["end"]) != (0x2C55890, 0x2C55A1B)
            or len(r["relocations"]) != 9
            or sha256(bytes.fromhex(r["object"])).hexdigest() != bodies_sha):
        raise ValueError("central label comparison")
    body, census = PACKET + "bodies.bin", PACKET + "census.json"
    return {
        "evidence_sha256": {body: bodies_sha, census: census_sha},
        "windows": [{
            "id": WINDOW_PREFIX + "2c55890",
            "label": "DEX registry deployer label, central spot_deploy 0x2c55890",
            "component": "dex-registry",
            "target": "node115",
            "start": r["start"],
            "end": r["end"],
            "target_body_sha256": sha256(bytes.fromhex(r["native"])).hexdigest(),
            "boundary_basis": "Complete #115 FDE, 0x294908a caller, Rust 1.95.0 FUNC "
                              "with nine checked RELA fields, CIE, CFI and LSDA.",
            "source_kind": "first-party clean-room rebuild",
            "source": {"path": body, "encoding": "binary", "offset": 0,
                       "length": 395, "body_sha256": bodies_sha},
            "evidence": census,
            "relocations": {"path": census, "pointer": ["records", 0, "relocations"]},
        }],
    }
