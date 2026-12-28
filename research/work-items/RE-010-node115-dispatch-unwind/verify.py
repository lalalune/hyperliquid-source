#!/usr/bin/env python3
"""Compare CFI and exception tables of the 105 action-dispatch FDEs with rebuilt Rust objects."""
import argparse
import collections
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
CLOSURE = ITEMS / "RE-010-node115-action-dispatch-closure/records.json"
GROUPS = ("core_dispatch_fdes", "router_handler_fdes", "shared_admission_helper_fdes", "router_caller_fdes")
PERSONALITY_SLOT, PERSONALITY = 0x64efa28, 0x5cad7b0


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


d = load(ITEMS / "RE-010-node115-dispatch-switches/verify.py", "unwind_dispatch")
require = d.require


def scope():
    """The declared component FDEs: 5 core, 92 handlers, 5 admission helpers, 3 callers."""
    data = json.loads(CLOSURE.read_text(encoding="utf-8"))
    rows = {int(r["start"], 16): int(r["end"], 16) for g in GROUPS for r in data[g]}
    require(len(rows) == sum(len(data[g]) for g in GROUPS) == 105, "scope")
    return rows


class Frames:
    """Linked FDE, CIE and LSDA records found through the sorted .eh_frame_hdr table."""

    def __init__(self, image):
        self.image = image
        head = image.named[".eh_frame_hdr"]
        base, pos = head["address"], head["offset"]
        require(image.blob[pos:pos+4] == b"\x01\x1b\x03\x3b", "eh_frame_hdr encoding")
        count, = struct.unpack_from("<I", image.blob, pos + 8)
        rows = struct.iter_unpack("<ii", image.blob[pos+12:pos+12+8*count])
        self.at = {base + pc: base + frame for pc, frame in rows}
        require(len(self.at) == count, "duplicate FDE start")
        require(image.relative()[PERSONALITY_SLOT] == PERSONALITY, "personality slot")

    def read(self, address, size):
        pos = self.image.offset(address)
        return self.image.blob[pos:pos+size]

    def record(self, address):
        size, = struct.unpack("<I", self.read(address, 4))
        return self.read(address, size + 4)

    def get(self, start):
        address = self.at[start]
        frame = self.record(address)
        back, pc, size, aug = struct.unpack_from("<IiIB", frame, 4)
        require(address + 8 + pc == start, "FDE start")
        cie = bytearray(self.record(address + 4 - back))
        lsda = None
        if aug:
            require(aug == 4, "augmentation size")
            lsda = address + 17 + struct.unpack_from("<i", frame, 17)[0]
            slot = address + 4 - back + 19 + struct.unpack_from("<i", cie, 19)[0]
            require(slot == PERSONALITY_SLOT, "personality")
            cie[19:23] = bytes(4)
        return dict(fde=address, size=size, cie=bytes(cie), code=frame[17+aug:], lsda=lsda)


def object_frames(obj, sizes):
    """Yield (symbol, text, operand mask, CIE, CFI, LSDA) for function sections with a wanted size."""
    data = obj.data.get(".eh_frame")
    if data is None:
        return
    fields = {r[0]: r for r in obj.relocations(".eh_frame")}
    for symbol, index, value, size in obj.functions:
        section = obj.sections[index]["name"]
        body = obj.data[section]
        if size not in sizes or value or len(body) != size:
            continue
        pc = [at for at, _, label, addend in fields.values() if (label, addend) == (section, 0)]
        require(len(pc) == 1 and fields[pc[0]][1] == 2, "object FDE")
        at = pc[0] - 8
        length, back = struct.unpack_from("<II", data, at)
        extent, aug = struct.unpack_from("<IB", data, at + 12)
        require(extent == size and aug in (0, 4), "object FDE header")
        head = at + 4 - back
        cie = data[head:head + 4 + struct.unpack_from("<I", data, head)[0]]
        inside = [(p - head, *fields[p][1:]) for p in fields if head <= p < head + len(cie)]
        lsda = None
        if aug:
            require(inside == [(19, 2, "DW.ref.rust_eh_personality", 0)] and cie[19:23] == bytes(4),
                    "object personality")
            _, kind, label, addend = fields[at + 17]
            require((kind, addend) == (2, 0) and ".rela" + label not in obj.data, "object LSDA")
            lsda = obj.data[label]
        else:
            require(not inside, "object CIE")
        mask = bytearray(size)
        operands = obj.relocations(section) if ".rela" + section in obj.data else ()
        for pos, kind, _, _ in operands:
            width = 8 if kind in (1, 24) else 4
            mask[pos:pos+width] = b"\1" * width
        yield symbol, body, mask, cie, data[at+17+aug:at+4+length], lsda


def same_text(body, mask, target):
    return len(body) == len(target) and all(m or x == y for x, y, m in zip(body, target, mask))


def compare(native, read, cie, code, lsda):
    """Return the trailing DW_CFA_nop surplus of the object, or raise on any difference."""
    require(cie == native["cie"], "CIE")
    common = min(len(code), len(native["code"]))
    require(code[:common] == native["code"][:common], "CFI")
    require(not any(code[common:]) and not any(native["code"][common:]), "CFI tail")
    require((lsda is None) == (native["lsda"] is None), "LSDA presence")
    if lsda is not None:
        require(read(native["lsda"], len(lsda)) == lsda, "LSDA")
    return len(code) - len(native["code"])


def scan(frames, rows, objects):
    """Match objects to FDEs by text; keep agreeing records and list text matches that differ."""
    sizes = collections.defaultdict(list)
    for start, end in rows.items():
        sizes[end - start].append(start)
    found, rejected = {}, set()
    for source, blob in objects:
        if blob[:4] != b"\x7fELF":
            continue  # saved LLVM bitcode
        for symbol, body, mask, cie, code, lsda in object_frames(d.Object(blob), sizes):
            for start in sizes[len(body)]:
                if not same_text(body, mask, frames.read(start, len(body))):
                    continue
                native = frames.get(start)
                try:
                    compare(native, frames.read, cie, code, lsda)
                except ValueError as error:
                    rejected.add((start, source, str(error)))
                    continue
                found.setdefault(start, dict(source=source, symbol=symbol.split(".llvm.")[0],
                                             cie=cie.hex(), cfi=code.hex(),
                                             lsda=None if lsda is None else lsda.hex()))
    return found, rejected


def check(frames, rows, records):
    require([r["start"] for r in records] == [hex(a) for a in sorted(rows)], "record set")
    totals = collections.Counter()
    for r in records:
        start, end = int(r["start"], 16), int(r["end"], 16)
        native = frames.get(start)
        require(rows[start] == end and native["size"] == end - start, "extent")
        lsda = None if r["lsda"] is None else bytes.fromhex(r["lsda"])
        pad = compare(native, frames.read, bytes.fromhex(r["cie"]), bytes.fromhex(r["cfi"]), lsda)
        require(r["fde"] == hex(native["fde"]) and r["trailing_nops"] == pad and
                r["lsda_va"] == (None if lsda is None else hex(native["lsda"])), "addresses")
        totals.update(fdes=1, text=end - start, cfi=min(len(native["code"]), len(r["cfi"]) // 2),
                      tables=lsda is not None, lsda=len(lsda or b""), padded=pad != 0)
    return dict(totals)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true", help="compile the sources again")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    frames, rows = Frames(d.read_target(d.NODE.read_bytes())), scope()
    path = HERE / "records.json"
    if args.rebuild or args.write:
        found, rejected = scan(frames, rows, load(HERE / "build.py", "unwind_build").objects())
        missing = [hex(a) for a in rows if a not in found]
        require(not missing, f"no agreeing object for {missing}")
        records = []
        for start in sorted(rows):
            native, row = frames.get(start), found[start]
            records.append(dict(start=hex(start), end=hex(rows[start]), fde=hex(native["fde"]),
                                lsda_va=None if native["lsda"] is None else hex(native["lsda"]),
                                trailing_nops=len(row["cfi"]) // 2 - len(native["code"]), **row))
        report = dict(target_sha256=d.SHA, personality=hex(PERSONALITY), records=records,
                      rejected=[dict(start=hex(a), source=s, difference=e) for a, s, e in sorted(rejected)])
        text = json.dumps(report, indent=1) + "\n"
        if args.write:
            path.write_text(text, encoding="utf-8")
        require(path.read_text(encoding="utf-8") == text, "records.json differs")
        for a, s, e in sorted(rejected):
            print(f"rejected {a:#x} {s}: {e}")
    report = json.loads(path.read_text(encoding="utf-8"))
    require(report["target_sha256"] == d.SHA and report["personality"] == hex(PERSONALITY), "target")
    totals = check(frames, rows, report["records"])
    print("node115", d.SHA)
    print(", ".join(f"{k} {v}" for k, v in totals.items()))


if __name__ == "__main__":
    main()
