#!/usr/bin/env python3
"""Rebuild and compare the node 115 utils::abi_decode instances."""
import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "core_writer_decoders"
HELPERS = ROOT / "research/work-items/RE-011-node115-evm-identity-batch-4/records.json"
# The library function that the three-word decoders share; its candidate has no d_<address> name.
LIBRARY = 0x3916b00
LIBRARY_SYMBOL = "TokenSeq$GT$15decode_sequence17h"
BODIES = (
    (LIBRARY, 0x3916cc2, None),
    (0x38d3880, 0x38d3987, "(uint64)"),
    (0x38d3990, 0x38d3ea6, "(uint8,uint32,uint32,uint64)"),
    (0x38d3eb0, 0x38d47a1, "(uint32,bool,uint64,uint64,bool,uint8,uint128)"),
    (0x38d47b0, 0x38d4f08, "(address,uint64,bool)"),
    (0x38d4f10, 0x38d548f, "(uint64,uint8,uint64)"),
    (0x38d5490, 0x38d5853, "(uint64,bool)"),
    (0x38d5860, 0x38d5f55, "(address,address,uint32,uint32,uint64,uint64)"),
    (0x38d5f60, 0x38d6541, "(address,bool,uint64)"),
    (0x38d6550, 0x38d6b2b, "(address,uint64,uint64)"),
    (0x38d6b30, 0x38d6ed0, "(address,uint8)"),
    (0x38d6ed0, 0x38d7271, "(uint64,address)"),
    (0x38d7280, 0x38d782b, "(uint8,uint64,uint64)"),
    (0x38d7830, 0x38d7b9b, "(uint32,uint128)"),
    (0x38d7ba0, 0x38d7f11, "(uint32,uint64)"),
)
# Symbol fragment in the candidate and the address it must select in the target.
PINNED = (
    ("drop_in_place$LT$alloy_sol_types..errors..Error", 0x38f9750),
    ("10decode_u64", 0x3897200),
    ("13panic_message", 0x452a890),
    (LIBRARY_SYMBOL.removesuffix("17h"), LIBRARY),
)
CONTROLS = ("flipped byte", "truncated body", "shifted target", "missing relocation", "swapped decoders",
            "wrong helper type")


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Image:
    def __init__(self, data):
        require(digest(data) == TARGET_SHA, "target digest differs")
        self.data, self.sections = data, sections(data)

    def read(self, va, size):
        for s in self.sections:
            if s["address"] and s["address"] <= va and va + size <= s["address"] + s["size"]:
                at = s["offset"] + va - s["address"]
                return self.data[at:at + size]
        raise ValueError(f"unmapped {va:#x}")


def object_functions(path):
    """Return {target start: (code, relocations, symbol)} for the decoders in one relocatable object."""
    data = path.read_bytes()
    shoff = struct.unpack_from("<Q", data, 40)[0]
    entsize, count, shstrndx = struct.unpack_from("<HHH", data, 58)
    heads = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * entsize) for i in range(count)]

    def body(i):
        return data[heads[i][4]:heads[i][4] + heads[i][5]]
    symtab = next((i for i, h in enumerate(heads) if h[1] == 2), None)
    if symtab is None:
        return {}
    strings = body(heads[symtab][6])

    def name(at, table):
        return table[at:table.index(b"\0", at)].decode()
    symbols = [struct.unpack_from("<IBBHQQ", body(symtab), at) for at in range(0, heads[symtab][5], 24)]

    def label(symbol, addend):
        own, local = name(symbol[0], strings), symbol[1] & 15 == 3
        if not local and not own.startswith(".L"):
            return own
        head = heads[symbol[3]]
        if head[2] & 0x10:  # mergeable literal: identify it by content
            at = symbol[4] + (addend + 4 if local else 0)
            return "constant." + body(symbol[3])[at:at + head[9]].hex()
        return own or name(head[0], body(shstrndx))
    found = {}
    for symbol in symbols:
        match = re.search(CRATE + r".*?\d+d_([0-9a-f]{7})17h", name(symbol[0], strings))
        library = LIBRARY_SYMBOL in name(symbol[0], strings)
        if symbol[1] & 15 != 2 or not symbol[5] or not (match or library):
            continue
        index, value, size = symbol[3], symbol[4], symbol[5]
        relocations = []
        for i, head in enumerate(heads):
            if head[1] != 4 or head[7] != index:
                continue
            rows = body(i)
            for at in range(0, len(rows), 24):
                offset, info, addend = struct.unpack_from("<QQq", rows, at)
                if value <= offset < value + size:
                    relocations.append({"offset": offset - value, "width": 4, "kind": info & 0xffffffff,
                                        "addend": addend, "symbol": label(symbols[info >> 32], addend)})
        relocations.sort(key=lambda r: r["offset"])
        found[LIBRARY if library else int(match[1], 16)] = (body(index)[value:value + size], relocations, name(symbol[0], strings))
    return found


def rebuild():
    with tempfile.TemporaryDirectory(prefix="core-writer-") as tmp:
        env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_TARGET_DIR=tmp)
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet",
                        "--manifest-path", str(PACKET / "harness/Cargo.toml")], check=True, env=env)
        found = {}
        for path in sorted((Path(tmp) / "release/deps").glob(CRATE + "-*.o")):
            for key, item in object_functions(path).items():
                require(found.setdefault(key, item) == item, f"two candidate bodies for {key:#x}")
    missing = [f"{b[0]:#x}" for b in BODIES if b[0] not in found]
    require(not missing, f"no candidate body for {missing}")
    groups = {}

    def number(symbol):
        """Drop path-dependent hashes; number same-named symbols by first use."""
        short = re.sub(r"\.llvm\.\d+$", "", re.sub(r"17h[0-9a-f]{16}E", "E", symbol))
        short = re.sub(r"anon\.[0-9a-f]{32}\.", "anon.", short).removeprefix(".text.").removeprefix("unlikely.")
        seen = groups.setdefault(short, [])
        key = symbol.removeprefix(".text.").removeprefix("unlikely.")
        if key not in seen:
            seen.append(key)
        return f"{short}@{seen.index(key) + 1}"
    out = []
    for start, _, _ in BODIES:
        code, relocations, own = found[start]
        out.append((code, [dict(r, symbol=number(r["symbol"])) for r in relocations], number(own)))
    return out


def operands(image, bodies):
    """Every symbol selects one target value across all bodies, and distinct symbols select distinct values."""
    bound = {}
    for (start, _, _), (_, relocations, _) in zip(BODIES, bodies, strict=True):
        for r in relocations:
            field = start + r["offset"]
            value = struct.unpack("<i", image.read(field, 4))[0] - r["addend"]
            key = r["symbol"]
            if r["kind"] == 23:  # R_X86_64_TPOFF32 is relative to the thread pointer, not to the field
                key = f"tls {key}"
            else:
                value += field
            if key.startswith("constant."):
                want = bytes.fromhex(key.split(".")[1].split("@")[0])
                require(image.read(value, len(want)) == want, f"literal at {value:#x} differs")
            require(bound.setdefault(key, value) == value, f"{key} selects two target values")
    require(len(set(bound.values())) == len(bound), "two symbols select one target value")
    return {k: hex(v) for k, v in sorted(bound.items())}


def check_callees(bodies, bound, types=None):
    """Facts that a relocation mask would hide: known callees and the failure helper of each argument tuple."""
    for part, va in PINNED:
        require({int(v, 16) for k, v in bound.items() if part in k} == {va}, f"operand {part} differs")
    helpers = {r["type_name"]: r["start"] for r in json.loads(HELPERS.read_text())["records"]
               if "type-check-fail" in r["id"]}
    for (start, _, kind), (_, relocations, _) in zip(BODIES, bodies, strict=True):
        if start == LIBRARY:
            continue
        kind = (types or {}).get(start, kind)
        reached = {int(bound[r["symbol"]], 16) for r in relocations if "type_check_fail_token" in r["symbol"]}
        # The (uint64) body leaves its check inside the shared decoder 0x3897200.
        require(reached == (set() if kind == "(uint64)" else {helpers[kind]}), f"{start:#x} checks another type")


def build_records(image, bodies):
    _, rows = eh_frame_records(image.data, image.sections)
    ends = {r["start"]: r["end"] for r in rows}
    bound = operands(image, bodies)
    check_callees(bodies, bound)
    records, offset = [], 0
    for (start, end, kind), (body, relocations, own) in zip(BODIES, bodies, strict=True):
        require(ends.get(start) == end, f"{start:#x} is not one complete FDE")
        target = image.read(start, end - start)
        result = compare(body, target, relocations)
        require(result["relocation_qualified"], f"{start:#x} differs outside relocations")
        if start == LIBRARY:
            names = {"id": f"node115-dep-alloy-decode-sequence-{start:x}", "component": "foundation",
                     "label": f"alloy-sol-types three-word TokenSeq::decode_sequence ({start:#x})",
                     "dependency": "vendored-crates"}
        else:
            names = {"id": f"node115-l1-shared-abi-decode-{start:x}", "component": "l1-shared",
                     "label": f"utils::abi_decode {kind} with panic guard ({start:#x})"}
        records.append({**names, "start": start, "end": end, "type_name": kind, "symbol": own,
                        "source_offset": offset, "target_body_sha256": digest(target),
                        "source_body_sha256": digest(body), "relocations": relocations, "comparison": result})
        offset += len(body)
    return {"schema_version": 1, "packet": PACKET.name,
            "target": {"path": "artifacts/node/115/hl-node", "sha256": TARGET_SHA},
            "operand_targets": bound, "records": records}


def load(recorded):
    data = (PACKET / "body.bin").read_bytes()
    require(len(data) == sum(r["end"] - r["start"] for r in recorded["records"]), "body.bin length differs")
    return [(data[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]], r["relocations"], r["symbol"])
            for r in recorded["records"]]


def rejected(action):
    try:
        action()
    except ValueError:
        return True
    return False


def controls(image, bodies):
    body, relocations, _ = bodies[1]
    start, size = BODIES[1][0], len(body)
    target = image.read(start, size)
    bound = operands(image, bodies)
    swapped = list(bodies)
    swapped[4], swapped[9] = swapped[9], swapped[4]
    results = (
        not compare(bytes([body[0] ^ 1]) + body[1:], target, relocations)["relocation_qualified"],
        rejected(lambda: compare(body[:-1], target, relocations)),
        not compare(body, image.read(start + 16, size), relocations)["relocation_qualified"],
        not compare(body, target, relocations[1:])["relocation_qualified"],
        rejected(lambda: build_records(image, swapped)),
        rejected(lambda: check_callees(bodies, bound, {0x38d7ba0: "(uint32,uint128)"})),
    )
    for name, ok in zip(CONTROLS, results, strict=True):
        require(ok, f"control failed: {name}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="rebuild, then write body.bin and records.json")
    ap.add_argument("--rebuild", action="store_true", help="also reproduce the committed bodies from source")
    args = ap.parse_args()
    image = Image(TARGET.read_bytes())
    if args.write:
        bodies = rebuild()
        (PACKET / "body.bin").write_bytes(b"".join(b for b, _, _ in bodies))
        (PACKET / "records.json").write_text(json.dumps(build_records(image, bodies), indent=1) + "\n")
    recorded = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_218_2334)
    bodies = load(recorded)
    if args.rebuild:
        require(rebuild() == bodies, "rebuild differs from the committed bodies")
    require(build_records(image, bodies) == recorded, "recorded comparison differs")
    controls(image, bodies)
    total = 0
    for r in recorded["records"]:
        c = r["comparison"]
        total += c["bytes"]
        print("PASS {:#x}..{:#x}: {} bytes, {} raw-equal, {}/{} outside {} relocations".format(
            r["start"], r["end"], c["bytes"], c["raw_equal_bytes"], c["equal_non_relocation_bytes"],
            c["non_relocation_bytes"], len(r["relocations"])))
    print(f"PASS {len(bodies)} functions, {total} bytes, {len(recorded['operand_targets'])} operand bindings, "
          f"{len(CONTROLS)} controls" + (", rebuilt" if args.rebuild else ""))


if __name__ == "__main__":
    main()
