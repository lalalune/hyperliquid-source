#!/usr/bin/env python3
"""Match the compiled staking record writers with #115 and check what every relocation refers to.

Without arguments: replay bodies.bin and records.json against the target, then run the controls.
--build DIR compiles the harness (DIR must be new) and searches all unregistered target functions.
--register writes the window shard and pins the evidence digests.
"""
import argparse
import bisect
import collections
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
_spec = importlib.util.spec_from_file_location("re010", ROOT / "research/work-items/RE-010-alt-action-serializers/rebuild.py")
B = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(B)

SHARD = "research/byte-windows/staking-proposal-writers.json"
REGISTRY = ROOT / "research/byte-windows.json"
TRIPLE = "x86_64-unknown-linux-gnu"
CRATE = "staking_record_writers"
UNITS = (16, 4, 1)
# Cargo hashes the path of path dependencies into symbol names, and codegen units are ordered by name.
FIXED = Path("/tmp/node115-re008-staking-proposal-writers")
PC32, PLT32 = 2, 4
GOT = (9, 41, 42)
SKIP = {0x41c02e0: "its second element calls rmp write_sint where the compiled tuple calls write_uint"}
MINE = {
    "CValidatorStakes": "staking", "CValidatorTotalDelegated": "staking", "L1VoteStakes": "staking",
    "PendingWithdrawals": "staking", "WeiNonce": "staking", "Withdrawal": "staking", "Stake": "staking",
    "Delegation": "staking", "ValidatorProfile": "staking", "VoteChoiceWeight": "staking",
    "SparseBl": "staking", "PairSn": "orderbook", "L1Map": "foundation", "Proposal": "staking",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def stem(symbol):
    return re.sub(r"17h[0-9a-f]{16}E?(\.llvm\.\d+)?$", "", symbol)


def mask(length, offsets):
    out = bytearray(length)
    for at in offsets:
        out[at:at + 4] = bytes([1]) * 4
    return out


def masked(body, offsets):
    out = bytearray(body)
    for at in offsets:
        out[at:at + 4] = bytes(4)
    return sha(bytes(out))


class Target(B.Image):
    def __init__(self, data):
        super().__init__(data)
        self.relative = {}
        for s in B.sections(data):
            if s["type"] == 4:
                for at, info, addend in struct.iter_unpack("<QQq", data[s["offset"]:s["offset"] + s["size"]]):
                    if info & 0xFFFFFFFF == 8:
                        self.relative[at] = addend


def registered():
    """Labels by start, and the sorted extents, of every #115 window outside this shard."""
    labels, spans = {}, []
    registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
    lists = [registry["windows"]]
    for path in registry["shards"]:
        if path != SHARD and (ROOT / path).exists():
            lists.append(json.loads((ROOT / path).read_text(encoding="utf-8"))["windows"])
    for windows in lists:
        for w in windows:
            if w["target"] == "node115":
                labels[w["start"]] = w.get("label", w["id"])
                spans.append((w["start"], w["end"]))
    return labels, sorted(spans)


def covered(spans, start, end):
    at = bisect.bisect_left(spans, (start, 0))
    return any(a < end and start < b for a, b in spans[max(0, at - 2):at + 2])


def compile_all(directory):
    FIXED.symlink_to(ROOT)
    try:
        for units in UNITS:
            target = directory / f"units-{units}"
            environment = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_TARGET_DIR=str(target.resolve()),
                               CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units))
            subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE,
                            "--manifest-path", str(FIXED / REL / "harness/Cargo.toml")], check=True, env=environment)
    finally:
        FIXED.unlink()


def functions(directory):
    """Per build: the functions, their data symbols, and the body of every symbol."""
    for units in UNITS:
        found, shared, bodies = [], {}, {}
        for path in sorted(directory.glob(f"units-{units}/{TRIPLE}/release/deps/*.o")):
            if path.read_bytes()[:4] != b"\x7fELF":
                continue
            here, data = B.read_object(path)
            shared.update(data)
            for name, body, fields in here:
                bodies[name] = (body, [f["offset"] for f, _ in fields])
                found.append((name, body, fields))
        yield units, found, shared, bodies


def references(image, labels, start, plain, resolved, bodies):
    """What each relocated operand refers to in the target, or None if a literal or table disagrees."""
    out = []
    for field, (kind, value) in zip(plain, resolved):
        address = image.operand(start, field["offset"])
        row = {"offset": field["offset"], "target": address}
        if kind in ("bytes", "table"):
            if B.refers(image, start, field["offset"], (kind, value)) is not True:
                return None
            row.update(kind=kind, value=value, status="equal")
        elif kind == "data":
            row.update(kind=kind, status="open")
        else:
            row.update(kind="call", symbol=stem(value))
            via = address
            if field["kind"] in GOT:
                via = row["through"] = image.relative.get(address)
            compiled, end = bodies.get(value), image.ends.get(via)
            if compiled and end and end - via == len(compiled[0]) and masked(*compiled) == masked(image.body(via), compiled[1]):
                row.update(status="callee equal", length=len(compiled[0]), fields=compiled[1], masked_sha256=masked(*compiled))
            else:
                method = re.search(r"([a-z_]+[a-z0-9_]*)$", re.sub(r"^.*(?<=[A-Za-z$])\d+(?=[a-z_]+[a-z0-9_]*$)", "", stem(value)))
                row["label"] = labels.get(via, "")
                if CRATE in value:
                    row["status"] = "other type argument" if row["label"] else "open"
                else:
                    row["status"] = "callee label" if method and method[1] in row["label"] else "open"
        out.append(row)
    return out


def search(directory, image):
    labels, spans = registered()
    by_size = collections.defaultdict(list)
    for start, end in image.ends.items():
        if not covered(spans, start, end):
            by_size[end - start].append(start)
    best = {}
    for units, found, shared, bodies in functions(directory):
        for name, body, fields in found:
            plain = [f for f, _ in fields]
            known = all(f["kind"] in (PC32, PLT32, *GOT) and (f["addend"] == -4 or w[0] == "bytes") for f, w in fields)
            if len(body) - 4 * len(plain) < 100 or not known:
                continue
            hidden = mask(len(body), [f["offset"] for f in plain])
            fixed = [i for i in range(len(body)) if not hidden[i]]
            resolved = [shared.get(w[1], w) if w[0] == "symbol" and f["kind"] == PC32 else w for f, w in fields]
            for start in by_size.get(len(body), ()):
                there = image.body(start)
                if any(there[i] != body[i] for i in fixed[:8]) or any(there[i] != body[i] for i in fixed):
                    continue
                rows = references(image, labels, start, plain, resolved, bodies)
                if rows is None:
                    continue
                score = sum(r["status"] == "open" for r in rows)
                if start not in best or score < best[start][0]:
                    best[start] = (score, name, body, plain, rows, units)
    return best


def classify(name):
    """(record, component, dependency) of a compiled symbol, or None if it is neither."""
    plain = stem(name)
    if CRATE in plain:
        for word, component in MINE.items():
            if re.search(rf"\.\.{word}(\$|$)", plain):
                return word, component, None
        return None
    if re.search(r"rmp|serde", plain):
        return plain, "foundation", "vendored-crates"
    return None


def write(directory):
    image = Target(B.NODE.read_bytes())
    bodies, sources, records, offsets = bytearray(), [], [], {}
    for start, (_, name, body, plain, rows, units) in sorted(search(directory, image).items()):
        kind = classify(name)
        if not kind or start in SKIP:
            continue
        if (name, body) not in offsets:
            offsets[name, body] = len(sources)
            sources.append({"symbol": name, "offset": len(bodies), "length": len(body), "sha256": sha(body),
                            "codegen_units": units, "relocations": [dict(f) for f in plain]})
            bodies += body
        records.append({"start": start, "end": start + len(body), "source": offsets[name, body], "record": kind[0],
                        "component": kind[1], "dependency": kind[2],
                        "raw_equal_bytes": sum(a == b for a, b in zip(body, image.body(start))), "references": rows})
    (HERE / "bodies.bin").write_bytes(bodies)
    payload = {"schema_version": 1, "target": "node115", "target_sha256": B.SHA, "sources": sources, "records": records}
    (HERE / "records.json").write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8")


def need(value, text):
    if not value:
        raise ValueError(text)


def verify(image, bodies, payload):
    """Recheck every record; raises ValueError on the first disagreement."""
    totals, seen = collections.Counter(), set()
    for record in payload["records"]:
        start, end, source = record["start"], record["end"], payload["sources"][record["source"]]
        at = hex(start)
        need(start not in seen, f"{at}: repeated")
        seen.add(start)
        need(image.ends.get(start) == end, f"{at}: not a whole unwind extent")
        body = bodies[source["offset"]:source["offset"] + source["length"]]
        need(len(body) == end - start and sha(body) == source["sha256"], f"{at}: source body")
        fields = [f["offset"] for f in source["relocations"]]
        there, hidden = image.body(start), mask(len(body), fields)
        need(all(h or a == b for h, a, b in zip(hidden, body, there)), f"{at}: code differs")
        need(sum(a == b for a, b in zip(body, there)) == record["raw_equal_bytes"], f"{at}: raw count")
        need([r["offset"] for r in record["references"]] == fields, f"{at}: references")
        for row in record["references"]:
            need(image.operand(start, row["offset"]) == row["target"], f"{at}: operand")
            if row["kind"] in ("bytes", "table"):
                need(B.refers(image, start, row["offset"], (row["kind"], row["value"])) is True, f"{at}: {row['kind']}")
            if row["status"] == "callee equal":
                via = row.get("through", row["target"])
                need(image.ends[via] - via == row["length"] and masked(image.body(via), row["fields"]) == row["masked_sha256"], f"{at}: callee")
            totals[f"references, {row['kind']} {row['status']}"] += 1
        group = record["dependency"] or record["component"]
        for key, amount in ((f"{group} windows", 1), (f"{group} bytes", end - start), ("windows", 1),
                            ("bytes", end - start), ("raw equal bytes before linking", record["raw_equal_bytes"])):
            totals[key] += amount
    return totals


def controls(image, bodies, payload):
    """Each change must be rejected."""
    first = payload["records"][0]
    source = payload["sources"][first["source"]]
    hidden = mask(source["length"], [f["offset"] for f in source["relocations"]])
    changed = bytearray(bodies)
    changed[source["offset"] + hidden.index(0)] ^= 1
    copies = [json.loads(json.dumps(payload)) for _ in range(4)]
    copies[0]["sources"][first["source"]]["sha256"] = sha(bytes(changed[source["offset"]:source["offset"] + source["length"]]))
    copies[1]["records"][0]["end"] -= 1
    rows = [[r for record in c["records"] for r in record["references"]] for c in copies]
    literal = next(r for r in rows[2] if r["kind"] == "bytes")
    literal["value"] = f"{int(literal['value'][:2], 16) ^ 1:02x}" + literal["value"][2:]
    next(r for r in rows[3] if r["status"] == "callee equal")["masked_sha256"] = "0" * 64
    cases = {"changed code byte": (bytes(changed), copies[0]), "shortened extent": (bodies, copies[1]),
             "changed literal": (bodies, copies[2]), "changed callee": (bodies, copies[3])}
    for name, (code, rows) in cases.items():
        try:
            verify(image, code, rows)
        except ValueError as error:
            print(f"rejected {name}: {error}")
        else:
            raise SystemExit(f"control accepted: {name}")


def register():
    _, spans = registered()
    image = Target(B.NODE.read_bytes())
    payload = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    used, windows = set(), []
    for record in payload["records"]:
        start, end, source = record["start"], record["end"], payload["sources"][record["source"]]
        if covered(spans, start, end):
            print(f"already registered: {hex(start)}")
            continue
        dependency = record["dependency"]
        windows.append({
            "id": f"node115-i3928-staking-proposal-writers-{start:x}",
            "label": record["record"][-90:] + ("" if dependency else " serializer") + f" ({hex(start)})",
            "component": record["component"], **({"dependency": dependency} if dependency else {}),
            "target": "node115", "start": start, "end": end, "target_body_sha256": sha(image.body(start)),
            "source": {"path": f"{REL}/bodies.bin", "encoding": "binary", "offset": source["offset"],
                       "length": source["length"], "body_sha256": source["sha256"]},
            "source_kind": ("published-crate rebuild" if dependency else "first-party clean-room rebuild")
                           + (" (one compiled body compared with several target copies)" if record["source"] in used else ""),
            "boundary_basis": "Complete #115 .eh_frame extent equal in length to the compiled function",
            "evidence": f"{REL}/records.json",
            "relocations": {"path": f"{REL}/records.json", "pointer": ["sources", record["source"], "relocations"]}})
        used.add(record["source"])
    (ROOT / SHARD).write_text(json.dumps({"schema_version": 1, "windows": windows}, separators=(",", ":")) + "\n", encoding="utf-8")
    registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
    if SHARD not in registry["shards"]:
        registry["shards"].append(SHARD)
    for name in ("bodies.bin", "records.json"):
        registry["evidence_sha256"][f"{REL}/{name}"] = sha((HERE / name).read_bytes())
    REGISTRY.write_text(json.dumps(registry, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    total = sum(w["end"] - w["start"] for w in windows)
    print(f"registered {len(windows)} windows, {total} bytes")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path)
    parser.add_argument("--search", type=Path, help="search an existing build directory again")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    if args.build:
        args.build.mkdir(parents=True)
        compile_all(args.build)
    if args.build or args.search:
        write(args.build or args.search)
    if args.register:
        return register()
    image, bodies = Target(B.NODE.read_bytes()), (HERE / "bodies.bin").read_bytes()
    payload = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    for name, value in sorted(verify(image, bodies, payload).items()):
        print(f"{name}: {value}")
    for record in payload["records"]:
        status = collections.Counter(r["status"] for r in record["references"])
        print(hex(record["start"]), record["end"] - record["start"], record["raw_equal_bytes"], dict(sorted(status.items())), record["record"])
    controls(image, bodies, payload)


if __name__ == "__main__":
    main()
