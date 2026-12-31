#!/usr/bin/env python3
"""Rebuild and compare the node 115 ReserveAccumulator MessagePack writers."""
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
CRATE = "reserve_accumulator_rmp"
SYMBOL = "Serialize$u20$for$u20$reserve_accumulator_rmp..records..ReserveAccumulator"
FIELDS = ("spot", "order_ntl", "max_px", "ema")
# Body sizes tell the two writer types apart: one borrows a byte buffer, the other owns it.
BORROWED, OWNED = 457, 877
# A third instance returns an error at once (mov al, 1; ret). It is not compared.
EXT_STUB = 3
BODIES = (
    (0x2d22840, 0x2d22a09, BORROWED),
    (0x58de5a0, 0x58de769, BORROWED),
    (0x2d22a10, 0x2d22d7d, OWNED),
    (0x420eb90, 0x420eefd, OWNED),
    (0x58de950, 0x58decbd, OWNED),
)
CONTROLS = ("flipped byte", "truncated body", "shifted target", "missing relocation", "swapped writers",
            "changed field name")


def _strict_object_pairs_221_0104(pairs):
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
    """Return {size: (code, relocations, symbol)} for the writers in one relocatable object."""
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
        if head[2] & 7 == 2:  # read-only data: a field name in its own section
            return "text." + body(symbol[3])[symbol[4] + (addend + 4 if local else 0):].hex()
        return own or name(head[0], body(shstrndx))
    found = {}
    for symbol in symbols:
        if symbol[1] & 15 != 2 or not symbol[5] or SYMBOL not in name(symbol[0], strings):
            continue
        index, value, size = symbol[3], symbol[4], symbol[5]
        if size == EXT_STUB:
            continue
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
        require(size not in found, "two writers of one size")
        found[size] = (body(index)[value:value + size], relocations, name(symbol[0], strings))
    return found


def rebuild():
    with tempfile.TemporaryDirectory(prefix="reserve-accumulator-") as tmp:
        env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_TARGET_DIR=tmp)
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet",
                        "--manifest-path", str(PACKET / "harness/Cargo.toml")], check=True, env=env)
        found = {}
        for path in sorted((Path(tmp) / "release/deps").glob(CRATE + "-*.o")):
            for key, item in object_functions(path).items():
                require(found.setdefault(key, item) == item, f"two candidate bodies of {key} bytes")
    require(set(found) == {BORROWED, OWNED}, f"candidate sizes are {sorted(found)}")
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
    for _, _, size in BODIES:
        code, relocations, own = found[size]
        out.append((code, [dict(r, symbol=number(r["symbol"])) for r in relocations], number(own)))
    return out


def operands(image, bodies):
    """In each copy a symbol selects one target address, and distinct symbols select distinct addresses."""
    copies = []
    for (start, _, _), (_, relocations, _) in zip(BODIES, bodies, strict=True):
        bound = {}
        for r in relocations:
            require(r["kind"] != 23, "unexpected thread-local field")
            field, key = start + r["offset"], r["symbol"]
            value = struct.unpack("<i", image.read(field, 4))[0] - r["addend"] + field
            if key.startswith(("constant.", "text.")):
                want = bytes.fromhex(key.split(".")[1].split("@")[0])
                require(image.read(value, len(want)) == want, f"data at {value:#x} differs")
            require(bound.setdefault(key, value) == value, f"{key} selects two target addresses")
        require(len(set(bound.values())) == len(bound), "two symbols select one target address")
        copies.append({k: hex(v) for k, v in sorted(bound.items())})
    return copies


def check_fields(image, fields=FIELDS):
    """Field names loaded by address, in code order: lea rsi, [name]; mov edx, length."""
    for start, end, size in BODIES:
        code = image.read(start, end - start)
        names = [image.read(start + m.start() + 7 + struct.unpack("<i", m[1])[0], m[2][0]).decode()
                 for m in re.finditer(rb"\x48\x8d\x35(.{4})\xba(.)\x00\x00\x00", code, re.S)]
        # The owned form writes the first three names as immediates, which the body comparison covers.
        require(names == list(fields if size == BORROWED else fields[-1:]), f"{start:#x} writes fields {names}")


def build_records(image, bodies):
    _, rows = eh_frame_records(image.data, image.sections)
    ends = {r["start"]: r["end"] for r in rows}
    bound = operands(image, bodies)
    check_fields(image)
    records, offset = [], 0
    for (start, end, size), (body, relocations, own) in zip(BODIES, bodies, strict=True):
        require(ends.get(start) == end, f"{start:#x} is not one complete FDE")
        target = image.read(start, end - start)
        result = compare(body, target, relocations)
        require(result["relocation_qualified"], f"{start:#x} differs outside relocations")
        form = "borrowed" if size == BORROWED else "owned"
        records.append({"id": f"node115-exchange-reserve-accumulator-rmp-{start:x}",
                        "label": f"ReserveAccumulator MessagePack writer, {form} byte buffer ({start:#x})",
                        "component": "exchange", "start": start, "end": end, "symbol": own,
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
    swapped = list(bodies)
    swapped[0], swapped[2] = swapped[2], swapped[0]
    results = (
        not compare(bytes([body[0] ^ 1]) + body[1:], target, relocations)["relocation_qualified"],
        rejected(lambda: compare(body[:-1], target, relocations)),
        not compare(body, image.read(start + 16, size), relocations)["relocation_qualified"],
        not compare(body, target, relocations[1:])["relocation_qualified"],
        rejected(lambda: build_records(image, swapped)),
        rejected(lambda: check_fields(image, ("spot", "order_ntl", "min_px", "ema"))),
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
    recorded = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_221_0104)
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
    print(f"PASS {len(bodies)} functions, {total} bytes, {len(FIELDS)} field names, {len(CONTROLS)} controls" + (", rebuilt" if args.rebuild else ""))


if __name__ == "__main__":
    main()
