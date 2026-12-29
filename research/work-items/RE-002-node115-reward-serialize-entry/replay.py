#!/usr/bin/env python3
"""Offline rebuild and static byte comparison for node #115 0x25b4b40.

The authenticated node is read, never executed. Both serde_json controls are
built with Cargo offline mode. --write refreshes this packet's bodies and JSON;
the default verifies committed records and rebuilds in a temporary directory.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x25B4B40
END = 0x25B4BF1
VALUE_START = 0x2666ED0
VALUE_END = 0x2666FDB
VALUE_SHA256 = "5f9cc6eeba64f6b57e04be62e96af63f7a10af03df0db725e40e82dfae66c4d4"
VERSIONS = ("1.0.154", "1.0.157")
RELOCATIONS = [
    {"offset": 43, "width": 4, "kind": 2, "addend": -4, "destination": 0x5F1454, "meaning": "comma literal"},
    {"offset": 56, "width": 4, "kind": 4, "addend": -4, "destination": 0x22F2F70, "meaning": "std::io::Write::write_all"},
    {"offset": 80, "width": 4, "kind": 4, "addend": -4, "destination": 0x25BF160, "meaning": "serde_json::ser::format_escaped_str"},
    {"offset": 92, "width": 4, "kind": 2, "addend": -4, "destination": 0x5F1455, "meaning": "colon literal"},
    {"offset": 105, "width": 4, "kind": 4, "addend": -4, "destination": 0x22F2F70, "meaning": "std::io::Write::write_all"},
    {"offset": 130, "width": 4, "kind": 4, "addend": -4, "destination": VALUE_START, "meaning": "inferred optional reward value serializer"},
    {"offset": 148, "width": 4, "kind": 9, "addend": -4, "destination": 0x64E13C8, "resolved_destination": 0x5C54780, "meaning": "GOT entry for serde_json::Error::io"},
    {"offset": 155, "width": 4, "kind": 2, "addend": -4, "destination": 0x5F2167, "meaning": "unreachable panic literal"},
    {"offset": 162, "width": 4, "kind": 2, "addend": -4, "destination": 0x6433B98, "meaning": "relocated core::panic::Location"},
    {"offset": 173, "width": 4, "kind": 9, "addend": -4, "destination": 0x64DF730, "resolved_destination": 0x1680E60, "meaning": "GOT entry for core::panicking::panic"},
]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs)


def load_elf(path):
    data = Path(path).read_bytes()
    return data, {s["name"]: s for s in sections(data)}


def read_va(data, secs, va, size):
    for sec in secs.values():
        if sec["address"] <= va and va + size <= sec["address"] + sec["size"]:
            off = sec["offset"] + va - sec["address"]
            return data[off:off + size]
    raise AssertionError(f"unmapped virtual address {va:#x}")


def body_at(data, secs, start, end):
    return read_va(data, secs, start, end - start)


def branch_target(data, secs, site, opcode, expected):
    raw = read_va(data, secs, site, 5)
    assert raw[0] == opcode, (hex(site), raw.hex())
    actual = site + 5 + struct.unpack_from("<i", raw, 1)[0]
    assert actual == expected, (hex(site), hex(actual), hex(expected))
    return actual


def relocation_destinations(target, secs):
    relative = {}
    rd = secs[".rela.dyn"]
    for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", target, pos)
        if (r_info & 0xFFFFFFFF) == 8:
            relative[r_off] = r_add
    rows = []
    for spec in RELOCATIONS:
        disp = struct.unpack_from("<i", target, secs[".text"]["offset"] + START - secs[".text"]["address"] + spec["offset"])[0]
        dest = START + spec["offset"] + 4 + disp
        assert dest == spec["destination"], (spec["offset"], hex(dest), hex(spec["destination"]))
        row = dict(spec)
        row["destination"] = hex(dest)
        if "resolved_destination" in spec:
            resolved = relative[dest]
            assert resolved == spec["resolved_destination"]
            row["resolved_destination"] = hex(resolved)
        rows.append(row)
    return rows, relative


def panic_location(target, secs, relative):
    va = 0x6433B98
    raw = read_va(target, secs, va, 24)
    ptr, length, line, column = struct.unpack("<QQII", raw)
    assert ptr == 0 and length == 59
    ptr = relative[va]
    path = read_va(target, secs, ptr, length).decode("ascii")
    assert (path, line, column) == ("/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs", 641, 42)
    return {"structure": hex(va), "file": path, "line": line, "column": column}


def candidate_addresses(binary):
    text = run(["nm", "-S", "-n", "-C", str(binary)])
    entries = {}
    applies = {}
    for line in text.splitlines():
        parts = line.split(None, 3)
        if len(parts) != 4:
            continue
        address, size, kind, name = parts
        if name == "serde_core::ser::SerializeMap::serialize_entry":
            entries[int(address, 16)] = int(size, 16)
        elif name in ("node115_reward_entry::apply_direct", "node115_reward_entry::apply_referenced"):
            applies[name.rsplit("_", 1)[1]] = int(address, 16)
    assert len(entries) == 2 and set(applies) == {"direct", "referenced"}, (entries, applies)
    result = {}
    for form, address in applies.items():
        dis = run(["objdump", "-d", "--start-address", str(address), "--stop-address", str(address + 20), "-C", str(binary)])
        match = re.search(r"jmp\s+([0-9a-f]+) <serde_core::ser::SerializeMap::serialize_entry>", dis)
        assert match, dis
        destination = int(match.group(1), 16)
        assert destination in entries
        result[form] = (destination, entries[destination])
    assert result["direct"][1] == 177, result
    assert result["referenced"][1] == 180, result
    return result


def extract_bodies(binary):
    data, secs = load_elf(binary)
    addresses = candidate_addresses(binary)
    output = {}
    for form, (start, size) in addresses.items():
        output[form] = body_at(data, secs, start, start + size)
    return output, addresses


def direct_record(candidate, target):
    assert len(candidate) == len(target) == 177
    result = compare(candidate, target, RELOCATIONS)
    masked = {i for r in RELOCATIONS for i in range(r["offset"], r["offset"] + 4)}
    result["raw_mismatch_offsets"] = [i for i, (a, b) in enumerate(zip(candidate, target)) if a != b]
    result["non_relocation_mismatch_offsets"] = [i for i in result["raw_mismatch_offsets"] if i not in masked]
    result["relocation_fields"] = len(RELOCATIONS)
    result["non_relocation_bytes"] = len(target) - 4 * len(RELOCATIONS)
    return result


def corruption_controls(candidate, target):
    baseline = direct_record(candidate, target)
    nonrel = bytearray(candidate)
    nonrel[114] ^= 1
    changed = direct_record(bytes(nonrel), target)
    assert not changed["relocation_qualified"]
    assert changed["raw_equal_bytes"] == baseline["raw_equal_bytes"] - 1
    assert changed["equal_non_relocation_bytes"] == baseline["equal_non_relocation_bytes"] - 1
    reloc = bytearray(candidate)
    reloc[43] ^= 1
    changed_reloc = direct_record(bytes(reloc), target)
    assert changed_reloc["relocation_qualified"] == baseline["relocation_qualified"]
    assert changed_reloc["equal_non_relocation_bytes"] == baseline["equal_non_relocation_bytes"]
    return {
        "non_relocation_flip_offset": 114,
        "non_relocation_flip": {k: changed[k] for k in ("raw_equal", "raw_equal_bytes", "relocation_qualified", "equal_non_relocation_bytes")},
        "relocation_flip_offset": 43,
        "relocation_flip": {k: changed_reloc[k] for k in ("raw_equal", "raw_equal_bytes", "relocation_qualified", "equal_non_relocation_bytes")},
    }


def build(version, temp_root):
    harness = temp_root / f"harness-{version}"
    shutil.copytree(HERE / "harness", harness)
    if version != "1.0.157":
        control = HERE / "controls" / f"serde_json-{version}"
        shutil.copy2(control / "Cargo.toml", harness / "Cargo.toml")
        shutil.copy2(control / "Cargo.lock", harness / "Cargo.lock")
    env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR=str(temp_root / f"target-{version}"))
    log = run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"], cwd=harness, env=env, stderr=subprocess.STDOUT)
    binary = temp_root / f"target-{version}" / "release" / "node115-reward-entry"
    bodies, addresses = extract_bodies(binary)
    return bodies, addresses, log


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target, secs = load_elf(ROOT / TARGET_REL)
    assert sha(target) == TARGET_SHA256
    target_body = body_at(target, secs, START, END)
    assert sha(target_body) == "a7b1d93691c8ae4d52680379aa4bdb0344339d2c10d918b840cf6b1478a60acb"
    value_body = body_at(target, secs, VALUE_START, VALUE_END)
    assert sha(value_body) == VALUE_SHA256
    relocations, relative = relocation_destinations(target, secs)
    location = panic_location(target, secs, relative)
    assert read_va(target, secs, 0x5EAC40, 6) == b"reward"
    assert read_va(target, secs, 0x5F1454, 2) == b",:"
    assert read_va(target, secs, 0x5F2167, 40) == b"internal error: entered unreachable code"
    wrapper_edge = branch_target(target, secs, 0x2338954, 0xE9, START)
    parent_edge = branch_target(target, secs, 0x22E0AC0, 0xE8, 0x2338940)

    with tempfile.TemporaryDirectory(prefix="node115-reward-entry-") as tmp:
        temp_root = Path(tmp)
        builds = {}
        for version in VERSIONS:
            bodies, addresses, build_log = build(version, temp_root)
            builds[version] = {"bodies": bodies, "addresses": addresses, "log": build_log}
        direct154 = builds["1.0.154"]["bodies"]["direct"]
        registered = (ROOT / "research/work-items/RE-002-i3929-harness-same-extent-wave3/bodies.bin").read_bytes()[30297:30297 + 177]
        assert sha(registered) == "70714e6a8bb6e3f7d0532187bca01c7a0aaafd88072fee56c4807ef82e4b3440"
        doc = {
            "schema_version": 1,
            "target": TARGET_REL,
            "target_sha256": TARGET_SHA256,
            "target_extent": {"start": hex(START), "end": hex(END), "bytes": 177, "body_sha256": sha(target_body)},
            "value_serializer": {"start": hex(VALUE_START), "end": hex(VALUE_END), "bytes": 267, "body_sha256": sha(value_body)},
            "inferred_specialization": "SerializeMap::serialize_entry<str, &Option<Vec<Vec<ruint::Uint<128, 2>>>>",
            "type_status": "inferred; not exact-body-validated",
            "direct_edges": {"wrapper_tail_jump": hex(wrapper_edge), "parent_call": hex(parent_edge), "wrapper": "0x2338940..0x2338977", "key": "reward"},
            "toolchain": run(["rustc", "+1.95.0", "-Vv"]).strip().splitlines(),
            "build": {"serde": "1.0.230", "ruint": "1.21.1", "serde_json_features": ["raw_value"], "offline": True, "locked": True},
            "relocations": relocations,
            "panic_location": location,
            "registered_wave3_control": {
                "body_path": "bodies/registered-wave3-direct.bin",
                "origin": "RE-002-i3929-harness-same-extent-wave3/bodies.bin offset 30297",
                "bytes": 177,
                "body_sha256": sha(registered),
                "comparison": direct_record(registered, target_body),
            },
            "candidates": {},
            "corruption_controls": corruption_controls(registered, target_body),
            "claim": "negative same-extent comparison; no relocation-qualified match and no gate credit",
        }
        for version in VERSIONS:
            for form, body in builds[version]["bodies"].items():
                start, size = builds[version]["addresses"][form]
                name = f"{form}-{version}.bin"
                rec = {"body_path": f"bodies/{name}", "bytes": len(body), "body_sha256": sha(body), "rebuilt_symbol_address": hex(start)}
                if form == "direct":
                    rec["comparison"] = direct_record(body, target_body)
                else:
                    rec["comparison"] = {"same_extent": False, "target_bytes": 177, "candidate_bytes": len(body), "reason": "extra-reference control moves the dereference before the colon write and is three bytes longer; no byte-equality credit"}
                doc["candidates"][f"{form}-{version}"] = rec

        if args.write:
            (HERE / "bodies").mkdir(exist_ok=True)
            (HERE / "bodies" / "target.bin").write_bytes(target_body)
            (HERE / "bodies" / "value-serializer.bin").write_bytes(value_body)
            (HERE / "bodies" / "registered-wave3-direct.bin").write_bytes(registered)
            for version in VERSIONS:
                for form, body in builds[version]["bodies"].items():
                    (HERE / "bodies" / f"{form}-{version}.bin").write_bytes(body)
            (HERE / "comparison.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
            (HERE / "offline.log").write_text("\n".join(f"serde_json {v}\n{builds[v]['log']}" for v in VERSIONS), encoding="utf-8")
        else:
            previous = json.loads((HERE / "comparison.json").read_text(encoding="utf-8"))
            assert previous == doc, "rebuilt comparison differs from committed comparison.json"
            assert (HERE / "bodies" / "target.bin").read_bytes() == target_body
            assert (HERE / "bodies" / "value-serializer.bin").read_bytes() == value_body
            assert (HERE / "bodies" / "registered-wave3-direct.bin").read_bytes() == registered
            for name, rec in doc["candidates"].items():
                body = builds[name.rsplit("-", 1)[1]]["bodies"][name.rsplit("-", 1)[0]]
                assert (HERE / rec["body_path"]).read_bytes() == body
        summary = {name: {"bytes": r["bytes"], "sha256": r["body_sha256"], "comparison": r["comparison"]} for name, r in doc["candidates"].items()}
        print(json.dumps({"target_sha256": TARGET_SHA256, "panic_location": location, "candidates": summary, "corruption_controls": doc["corruption_controls"]}, indent=2))
        print("VERIFIED: authenticated target, ten relocation destinations, panic Location, direct edges, two offline rebuilds, and corruption controls")


if __name__ == "__main__":
    main()
