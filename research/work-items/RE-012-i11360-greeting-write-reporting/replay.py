"""Replay the issue #11360 greeting-write reporting/codegen-unit experiment."""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from bole_rate115 import SHA256, load_image

_shared_path = HERE.parent / "RE-012-node115-registry-keys" / "replay.py"
_spec = importlib.util.spec_from_file_location("node115_registry_replay", _shared_path)
_shared = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_shared)
Units, stable = _shared.Units, _shared.stable

START = 0x2B7A290
SIZE = 4755
NOW = 0x5C842E0
SUB = 0x5C84210
OBSERVER_SLOT = 0x64E7798
OBSERVER = 0x47855C0
NOW_FIELDS = [201, 850, 2497, 2557, 3857]
SUB_FIELDS = [918, 3917]
OBSERVER_FIELD = 1032
VARIANTS = {
    "baseline-cgu8": ("baseline", False, 8),
    "reports-cgu8": ("reports", True, 8),
    "reports-cgu1": ("reports-cgu1", True, 1),
}
OBSERVER_SYMBOL = "_ZN9net_utils3tcp12asynchronous11Compression6record"
EXPECTED_ADDED = {
    "_RNvMNtNtNtNtCs_3std3sys3pal4unix4timeNtB2_8Timespec3now": 2,
    "_RNvMNtNtNtNtCs_3std3sys3pal4unix4timeNtB2_8Timespec12sub_timespec": 1,
    ".LCPI": 3,
    OBSERVER_SYMBOL: 1,
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def target_image():
    image = load_image()
    image.read = lambda va, n: image.blob[image.offset(va):image.offset(va) + n]
    return image


def branch_target(pc, code, field):
    return pc + field + 4 + struct.unpack_from("<i", code, field)[0]


def observe_native(target, relative):
    """Validate selected native call fields; offsets are relocation-field offsets."""
    require(len(target) == SIZE, "native write_timed extent")
    calls = []
    for field, destination in [(x, NOW) for x in NOW_FIELDS] + [(x, SUB) for x in SUB_FIELDS]:
        pc = START + field - 1
        code = target[field - 1:field + 4]
        require(len(code) == 5 and code[0] == 0xE8, f"native direct call opcode at {pc:#x}")
        require(branch_target(pc, code, 1) == destination, f"native direct call target at {pc:#x}")
        calls.append({"field": field, "instruction": code.hex(), "destination": hex(destination)})
    pc = START + OBSERVER_FIELD - 2
    code = target[OBSERVER_FIELD - 2:OBSERVER_FIELD + 4]
    require(len(code) == 6 and code[:2] == b"\xff\x15", "native observer GOT call opcode")
    require(branch_target(pc, code, 2) == OBSERVER_SLOT, "native observer GOT slot")
    slot_destination = relative(OBSERVER_SLOT) if callable(relative) else relative[OBSERVER_SLOT]
    require(slot_destination == OBSERVER, "native observer slot destination")
    return {
        "direct_calls": calls,
        "observer": {
            "field": OBSERVER_FIELD,
            "instruction": code.hex(),
            "slot": hex(OBSERVER_SLOT),
            "destination": hex(OBSERVER),
        },
    }


def comparison(source, target, relocations):
    result = {
        "extent_equal": len(source) == len(target),
        "raw_equal_body": source == target,
        "raw_equal_bytes": None,
        "relocation_masked_equal_body": None,
        "non_relocation_bytes": None,
        "equal_non_relocation_bytes": None,
    }
    if len(source) != len(target):
        return result
    masked = set()
    for row in relocations:
        require(type(row["offset"]) is int and row["width"] == 4, "relocation field width")
        require(row["kind"] in (2, 4, 9, 19, 22, 23, 41, 42), "relocation field kind")
        masked.update(range(row["offset"], row["offset"] + 4))
    require(all(0 <= x < len(source) for x in masked), "relocation field outside body")
    ordinary = set(range(len(source))) - masked
    result.update(
        raw_equal_bytes=sum(a == b for a, b in zip(source, target)),
        relocation_masked_equal_body=all(source[x] == target[x] for x in ordinary),
        non_relocation_bytes=len(ordinary),
        equal_non_relocation_bytes=sum(source[x] == target[x] for x in ordinary),
    )
    return result


def relocation_rows(fn):
    obj, _, section, _ = fn
    rows = []
    for offset, kind, addend, symbol in obj.rela(section):
        rows.append({
            "offset": offset,
            "width": 4,
            "kind": kind,
            "addend": addend,
            "symbol": stable(symbol[0]),
        })
    return rows


def select_write_timed(directory):
    units = Units(directory, "greeting-write")
    matches = []
    for name in units.all:
        if not name.startswith(".") and "11write_timed28" in name:
            matches.append(units.func(None, (name, "", 0, 0, 0)))
    require(len(matches) == 1, f"one write_timed body in {directory}")
    return matches[0], units.binary


def extract(build_root):
    image = target_image()
    first, end = image.exact_fde(START)
    require(first == START and end - first == SIZE, "native FDE bounds")
    target = image.read(START, SIZE)
    native = observe_native(target, image.relative())
    report = {
        "issue": 11360,
        "component": "transport",
        "target": {
            "path": "artifacts/node/115/hl-node",
            "sha256": SHA256,
            "start": hex(START),
            "end": hex(end),
            "size": SIZE,
            "body_sha256": sha(target),
        },
        "native": native,
        "build": {
            "rustc": "1.95.0",
            "profile": "release",
            "lto": "thin",
            "overflow_checks": True,
            "net_utils_codegen_units": 24,
            "repeat_builds": 2,
        },
        "variants": {},
    }
    bodies = {}
    for label, (directory, reports, cgu) in VARIANTS.items():
        fn, binary = select_write_timed(build_root.parent / f"{build_root.name}-{directory}")
        repeat, repeat_binary = select_write_timed(build_root.parent / f"{build_root.name}-{directory}-b")
        rows = relocation_rows(fn)
        repeat_rows = relocation_rows(repeat)
        code = fn[3]
        require(fn[3] == repeat[3] and rows == repeat_rows, f"repeat build differs for {label}")
        bodies[label] = code.hex() + "\n"
        report["variants"][label] = {
            "body_file": f"bodies/{label}.hex",
            "tcp_reports": reports,
            "driver_codegen_units": cgu,
            "cargo_binary": binary,
            "repeat_cargo_binary": repeat_binary,
            "symbol": stable(fn[1]),
            "size": len(code),
            "body_sha256": sha(code),
            "repeat_body_sha256": sha(repeat[3]),
            "repeat_relocations_equal": True,
            "relocation_fields": len(rows),
            "relocations": rows,
            "comparison": comparison(code, target, rows),
        }
    baseline = report["variants"]["baseline-cgu8"]["relocations"]
    reports = report["variants"]["reports-cgu8"]["relocations"]
    added = Counter(x["symbol"] for x in reports) - Counter(x["symbol"] for x in baseline)
    removed = Counter(x["symbol"] for x in baseline) - Counter(x["symbol"] for x in reports)
    report["feature_delta"] = {
        "size_bytes": report["variants"]["reports-cgu8"]["size"] - report["variants"]["baseline-cgu8"]["size"],
        "added_symbol_counts": dict(added),
        "removed_symbol_counts": dict(removed),
        "timing_relocations": [x for x in reports if "Timespec" in x["symbol"] or x["symbol"] == OBSERVER_SYMBOL],
    }
    require(dict(added) == EXPECTED_ADDED and not removed, "unexpected reporting relocation delta")
    require(report["feature_delta"]["size_bytes"] == 185, "unexpected reporting size delta")
    return report, bodies, target, image.relative()


def validate(report, bodies, target, relative):
    require(report["target"]["sha256"] == SHA256, "target identity")
    require(report["target"]["size"] == len(target) == SIZE, "target extent")
    require(report["target"]["body_sha256"] == sha(target), "target body digest")
    require(observe_native(target, relative) == report["native"], "native observations")
    for label in VARIANTS:
        row = report["variants"][label]
        code = bytes.fromhex(bodies[label])
        require(row["size"] == len(code), f"retained size for {label}")
        require(row["body_sha256"] == sha(code), f"retained body digest for {label}")
        require(row["repeat_body_sha256"] == row["body_sha256"], f"repeat digest for {label}")
        require(row["repeat_relocations_equal"] is True, f"repeat relocations for {label}")
        require(row["relocation_fields"] == len(row["relocations"]), f"relocation count for {label}")
        require(comparison(code, target, row["relocations"]) == row["comparison"], f"comparison for {label}")
        require(not row["comparison"]["raw_equal_body"], f"unaccepted raw match for {label}")
        require(row["comparison"]["relocation_masked_equal_body"] is not True, f"unaccepted masked match for {label}")
    baseline = report["variants"]["baseline-cgu8"]["relocations"]
    reports = report["variants"]["reports-cgu8"]["relocations"]
    added = Counter(x["symbol"] for x in reports) - Counter(x["symbol"] for x in baseline)
    removed = Counter(x["symbol"] for x in baseline) - Counter(x["symbol"] for x in reports)
    require(dict(added) == report["feature_delta"]["added_symbol_counts"] == EXPECTED_ADDED, "added feature symbols")
    require(dict(removed) == report["feature_delta"]["removed_symbol_counts"] == {}, "removed feature symbols")
    require(report["feature_delta"]["size_bytes"] == 185, "feature size delta")


def retained():
    report = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    bodies = {label: (HERE / "bodies" / f"{label}.hex").read_text(encoding="utf-8") for label in VARIANTS}
    return report, bodies


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-root", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.build_root:
        report, bodies, target, relative = extract(args.build_root)
        if args.write:
            (HERE / "bodies").mkdir(exist_ok=True)
            (HERE / "records.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            for label, data in bodies.items():
                (HERE / "bodies" / f"{label}.hex").write_text(data, encoding="utf-8")
        else:
            expected_report, expected_bodies = retained()
            require(
                report == expected_report and bodies == expected_bodies,
                "fresh evidence differs from retained packet",
            )
    else:
        report, bodies = retained()
        image = target_image()
        first, end = image.exact_fde(START)
        require(first == START and end - first == SIZE, "native FDE bounds")
        target = image.read(START, SIZE)
        relative = image.relative()
    validate(report, bodies, target, relative)
    print(SHA256)
    for label, row in report["variants"].items():
        c = row["comparison"]
        print(label, row["size"], row["body_sha256"], row["relocation_fields"],
              None if c["raw_equal_bytes"] is None else
              (c["raw_equal_bytes"], c["equal_non_relocation_bytes"], c["non_relocation_bytes"]))
    print("feature_delta", report["feature_delta"]["size_bytes"], report["feature_delta"]["added_symbol_counts"])
    print("validated: native call fields, two builds, retained bodies and non-identity controls")


if __name__ == "__main__":
    main()
