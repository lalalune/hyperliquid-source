"""Only the additional singleton visitors, including both separately bound upper copies."""
import sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
from register_census_delta import sha


def require(condition, message):
    if not condition:
        raise ValueError(message)


WINDOW_PREFIX = "node115-abci-bound-fields-"
D = HERE.relative_to(ROOT).as_posix()
EXPECTED = [
    (0x3b84370, 1419, 21),
    (0x3bca370, 1067, 14),
    (0x3d1cac0, 1051, 14),
    (0x3d1d470, 1003, 13),
    (0x3d24e80, 843, 10),
    (0x3d25f00, 939, 12),
    (0x3d26c30, 1728, 26),
    (0x43037c0, 939, 13),
    (0x4307310, 795, 10),
    (0x4426b20, 875, 11),
    (0x44e6290, 971, 13),
    (0x44e7090, 1131, 15),
    (0x44eb3e0, 827, 10),
    (0x4504270, 1323, 19),
    (0x5206e20, 785, 10),
    (0x566ff20, 1057, 15),
]


def historical_delta(records, bodies_sha, census_sha):
    require(bool(bodies_sha) and bool(census_sha), "empty evidence sha")
    windows = []
    body = D + "/bodies.bin"
    record = D + "/census.json"
    offset = 0
    for i, (r, (va, length, count)) in enumerate(zip(records, EXPECTED, strict=True)):
        if (r["start"], r["end"], r["source_offset"]) != (va, va+length, offset):
            raise ValueError("unexpected extent")
        windows.append(dict(
            id=WINDOW_PREFIX + f"{va:x}", component="abci", target="node115",
            start=va, end=va+length, target_body_sha256=r["target_body_sha256"],
            label=f"ABCI root visitor over {count} singleton fields ({va:#x})",
            boundary_basis="Complete #115 FDE, Rust STT_FUNC and matching executable CFI program",
            source_kind="Rust 1.95.0 slot-first nested try_for_each over root fields",
            source=dict(path=body, encoding="binary", offset=offset, length=length,
                        body_sha256=r["source_body_sha256"]),
            evidence=record, relocations=dict(path=record, pointer=["records", i, "relocations"])))
        offset += length
    return dict(windows=windows, evidence_sha256={body: bodies_sha, record: census_sha})


# Keep the full model in the frozen inventory. Only previously uncovered
# extents belong to this packet in the live registry.
COVERED = {0x5206e20, 0x566ff20}


def build_delta(records, bodies_sha, census_sha):
    delta = historical_delta(records, bodies_sha, census_sha)
    delta["windows"] = [r for r in delta["windows"] if r["start"] not in COVERED]
    require(len(delta["windows"]) == 14, "unexpected visitor delta")
    return delta
