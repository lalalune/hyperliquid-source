"""Static unwind comparison for the seven registered proposer ordering helpers."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as unwind

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GROUPS = {"order": ("order", "scratch"), "pivots": ("pivots",)}
SCRATCH = 0x54011A0
STARTS = {SCRATCH, 0x53DDC30, 0x53EAEC0, 0x4E675F0, 0x4E69260, 0x53DF410, 0x53DF9F0}
PREFIX = "RE-008-node115-consensus-high-proposer-"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def encode(frame):
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()}


def capture(image, va, body_hash):
    frame = image.frame(va)
    require(digest(image.body(va, frame["range"])) == body_hash, "wrong function bytes")
    header = image.secs[".eh_frame_hdr"]
    pos, base = header["offset"], header["address"]
    encoding, pointer, count = struct.unpack_from("<4siI", image.data, pos)
    require(encoding == b"\x01\x1b\x03\x3b" and 12+8*count == header["size"]
            and base+4+pointer == image.secs[".eh_frame"]["address"], "header layout")
    entry = struct.pack("<ii", va-base, frame["fde"]-base)
    table = image.data[pos+12:pos+header["size"]]
    at = table.find(entry)
    require(at >= 0 and at % 8 == 0 and table.count(entry) == 1, "wrong FDE index entry")
    return dict(frame=encode(frame), header_va=base, index=at//8, index_hex=entry.hex(),
                fde_hex=image._record_bytes(frame["fde"]).hex(),
                cie_hex=image._record_bytes(frame["cie_va"]).hex(), body_sha256=body_hash)


def compare(compiled, target):
    require(not (set(unwind.differences(compiled, target)) - {"cfa"}), "unwind mismatch")
    result = unwind.cause(compiled, target)
    require(result in ("equal", "padding"), "CFA instructions differ")
    if result == "padding":
        require(abs(len(compiled["cfa"])-len(target["cfa"])) == 4, "unexpected padding")
    if target["start"] == SCRATCH:
        for frame in (compiled, target):
            require(frame["personality"] == "rust_eh_personality"
                    and frame["types"] == () and frame["filters"] == {}
                    and frame["sites"] == [(1465, 6, 1473, 0), (1471, 34, 0, 0)],
                    "wrong scratch cleanup")
    else:
        require(target["lsda"] is None and target["personality"] is None, "unexpected table")
    return result


def controls(compiled, target):
    rejected = 0
    for field in ("cie", "cfa", "lsda"):
        data = compiled[field]
        for i in range(len(data or b"")):
            mutated = bytearray(data)
            mutated[i] ^= 1
            try:
                compare({**compiled, field: bytes(mutated)}, target)
            except ValueError:
                rejected += 1
            else:
                raise ValueError(f"{field} mutation survived at {i}")
    return rejected


def build(group):
    harness = HERE.parent / (PREFIX + group) / "harness"
    require("registry+" not in (harness / "Cargo.lock").read_text(), "registry dependency")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                        "--", "-C", "link-arg=-Wl,--emit-relocs"], cwd=harness, check=True,
                       env=dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp + "/target"))
        return unwind.Image((Path(tmp) / "target/release" / ("proposer_" + group)).read_bytes())


def extract(group, node):
    compiled = build(group)
    rows = []
    for packet in GROUPS[group]:
        data = json.loads((HERE.parent / (PREFIX + packet) / "records.json").read_bytes())
        require(data["target_sha256"] == SHA, "packet identity")
        for r in data["records"]:
            start = r["start"]
            require(start in STARTS, "unexpected helper")
            symbol = r["source_symbol"]
            va = compiled.symbols[symbol]
            require(va == r["source_va"], "changed source placement")
            src = capture(compiled, va, r["source_body_sha256"])
            dst = capture(node, start, r["target_body_sha256"])
            a, b = compiled.frame(va), node.frame(start)
            rows.append(dict(start=start, symbol=symbol, source=src, target=dst,
                             result=compare(a, b), rejected=controls(a, b)))
    return rows


def replay(packet):
    node = unwind.load_target()
    rows = packet["records"]
    require(packet["sha256"] == SHA and sorted(r["start"] for r in rows) == sorted(STARTS),
            "packet scope")
    for row in rows:
        va = row["start"]
        actual = capture(node, va, row["target"]["body_sha256"])
        require(json.loads(json.dumps(actual)) == row["target"], "target record")
        compiled = row["source"]["frame"].copy()
        for key in ("cie", "cfa", "lsda"):
            if compiled[key] is not None:
                compiled[key] = bytes.fromhex(compiled[key])
        if compiled["lsda"] is not None:
            compiled["types"] = tuple(compiled["types"])
            compiled["sites"] = list(map(tuple, compiled["sites"]))
        target = node.frame(va)
        require(compare(compiled, target) == row["result"]
                and controls(compiled, target) == row["rejected"], "comparison")
        print(hex(va), row["result"], "CFA bytes", len(compiled["cfa"]), len(target["cfa"]),
              "sites", target["sites"], "rejected", row["rejected"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    require(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler")
    print(HERE.name, SHA, version)
    (ROOT / "work").mkdir(exist_ok=True)
    node = unwind.load_target()
    rows = []
    for group in GROUPS:
        first = extract(group, node)
        require(first == extract(group, node), "different independent builds")
        print(group, "two empty-home builds agree")
        rows.extend(first)
    blob = json.dumps(dict(sha256=SHA, compiler=version, records=rows), indent=2) + "\n"
    replay(json.loads(blob))
    path = HERE / "records.json"
    if args.write:
        path.write_text(blob)
    require(path.read_text() == blob, "records.json")


if __name__ == "__main__":
    main()
