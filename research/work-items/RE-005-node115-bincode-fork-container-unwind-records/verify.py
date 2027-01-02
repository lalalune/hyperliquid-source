#!/usr/bin/env python3
"""RE-005: unwind records and exception tables of 25 node #115 container codecs.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  verify.py --check     compare the committed compiled records with the target
  verify.py --rebuild   also recompile the sources below and require identical records
  verify.py --write     --rebuild, then write records.json

Each window is bound to one compiled function by its body and relocation list. That function's object gives the CIE,
the FDE and the .gcc_except_table record (LSDA). The target is parsed, never executed.
"""
import argparse
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WI = ROOT / "research/work-items"
VECENC = WI / "RE-005-node115-bincode-fork-vec-encode-reloc-placements"
OWNED = WI / "RE-005-node115-bincode-fork-owned-element-decoders"
ENCODE = WI / "RE-005-i3929-serialization-encode-to-vec-and-u8x20"
Target = runpy.run_path(str(WI / "RE-005-node115-bincode-fork-unwind-records/verify.py"))["Target"]
TARGET = "artifacts/node/115/hl-node"
PERSONALITY, LSDA = 19, 17                  # offsets of the two pointers in a zPLR CIE and its FDE
PC32 = 2
# Build that reproduces code and exception table: harness/ with one unit kept apart from the decoders, or the
# harness of the packet that matched the body.
INT = (0x232be90, 0x232c140, 0x232c3c0, 0x232c5f0, 0x232c8a0, 0x232cb60, 0x232cd90, 0x232cfe0, 0x232d270, 0x232d520, 0x232dae0)
ELEMENT = (0x58251a0, 0x58253f0, 0x5825670, 0x5825bb0, 0x5826110)


def check(ok, what):
    if not ok:
        raise ValueError(what)


def i32(data, at):
    if isinstance(at, bool) or not 0 <= at <= len(data) - 4:
        raise ValueError('i32 offset out of data: %r' % (at,))
    return struct.unpack_from("<i", data, at)[0]


def uleb(data, at):
    value = shift = 0
    while True:
        value |= (data[at] & 127) << shift
        at, shift = at + 1, shift + 7
        if not data[at - 1] & 128:
            return value, at


def frame(obj, idx):
    """CIE, FDE and LSDA of one function section, with the two pointers located through relocations."""
    eh, = [i for i in range(len(obj.sh)) if obj.section_name(i) == ".eh_frame"]
    data, rels, pos, cies, found = obj.section(eh), {r[0]: r for r in obj.rel[eh]}, 0, {}, []
    while pos < len(data):
        end = pos + 4 + struct.unpack_from("<I", data, pos)[0]
        cid = struct.unpack_from("<I", data, pos + 4)[0]
        if cid == 0:
            cies[pos] = end
        else:
            _, kind, add, sym = rels[pos + 8]
            _, stype, shndx, value, _ = obj.syms[sym]
            check(kind == PC32, "pc_begin")
            if shndx == idx:
                check(add + (0 if stype == 3 else value) == 0, "FDE starts at function")
                found.append((pos, end, pos + 4 - cid))
        pos = end
    (pos, end, cie), = found
    _, kind, add, sym = rels[cie + PERSONALITY]
    check((kind, add, obj.syms[sym][0]) == (PC32, 0, "DW.ref.rust_eh_personality"), "personality")
    _, kind, add, sym = rels[pos + LSDA]
    _, stype, shndx, value, _ = obj.syms[sym]
    check(kind == PC32 and add + (0 if stype == 3 else value) == 0, "LSDA pointer")
    check(obj.section_name(shndx).startswith(".gcc_except_table.") and not obj.rel.get(shndx), "LSDA section")
    return dict(fde_range=i32(data, pos + 12), last_in_object=end == len(data), cie=data[cie:cies[cie]].hex(),
                program=data[pos + LSDA + 4:end].hex(), lsda=obj.section(shndx).hex())


def cargo(manifest, target, units, cfg=""):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), RUSTFLAGS="-C save-temps" + cfg,
               CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units))
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--manifest-path", str(manifest)],
                   check=True, env=env, capture_output=True)


def functions(target):
    """(object, section) of every function that fills its own section."""
    Object = runpy.run_path(str(WI / "RE-005-node115-bincode-fork-cross-cgu-reloc-placements/rebuild.py"))["Object"]
    objects = [Object(p.read_bytes()) for p in sorted((target / "release/deps").glob("app-*.o"))]
    return [(obj, idx) for obj in objects for _, kind, idx, value, size in obj.syms
            if kind == 2 and idx and value == 0 and size == len(obj.section(idx))]


def windows():
    """(start, body, relocation fields, original build) of the 25 bodies compiled by the two linking packets."""
    out = [(rec["start"], body, rec["relocations"], rec["packet"])
           for rec, body in runpy.run_path(str(VECENC / "rebuild.py"))["sources"]()]
    bodies = (OWNED / "source-code.bin").read_bytes()
    out += [(int(r["start"], 16), bodies[r["source_offset"]:r["source_offset"] + r["size"]], r["relocations"], OWNED.name)
            for r in json.loads((OWNED / "facts.json").read_bytes())["windows"]]
    return sorted(out, key=lambda w: w[0])


def compile_records():
    rows, built = [], {}
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        for name in ("int", "element"):
            cargo(HERE / "harness/Cargo.toml", tmp / name, 3, f' --cfg apart="{name}"')
            built[name] = functions(tmp / name)
        cargo(OWNED / "harness/Cargo.toml", tmp / "owned", 16)
        built[OWNED.name] = functions(tmp / "owned")
        runpy.run_path(str(ENCODE / "rebuild.py"))["compile_templates"](target_dir=tmp / "encode")
        built[ENCODE.name] = functions(tmp / "encode")
        for start, body, relocations, origin in windows():
            build = "int" if start in INT else "element" if start in ELEMENT else origin
            want = [(r["offset"], r["type"], r["addend"]) for r in relocations]
            hits = [frame(obj, idx) for obj, idx in built[build]
                    if obj.section(idx) == body and [r[:3] for r in sorted(obj.rel[idx])] == want]
            check(hits and all(h == hits[0] for h in hits), f"compiled function for {start:#x}")
            rows.append(dict(start=hex(start), size=len(body), build=build, **hits[0]))
    return json.loads(json.dumps(rows))


def linked_program(row):
    """LLVM pads the last FDE of an object to 8 bytes; a linked FDE is padded to 4."""
    program = bytes.fromhex(row["program"])
    return program[:-4] if row["last_in_object"] and program.endswith(bytes(4)) else program


class Records:
    def __init__(self):
        self.t = Target((ROOT / TARGET).read_bytes())
        s = self.t.secs[".gcc_except_table"]
        self.low, self.high, self.off = s["address"], s["address"] + s["size"], s["offset"] - s["address"]
        # Personality slots of all zPLR CIEs; the Rust one is the only slot relocated to code in this file.
        slots = {at + PERSONALITY + i32(cie, PERSONALITY) for at, cie in self.t.cies.items() if cie[9:14] == b"zPLR\0"}
        relative = self.relative(slots)
        check(len(slots) == 2 and len(relative) == 1, f"personality slots {slots}")
        self.rust, = relative

    def relative(self, slots):
        """Slots with an R_X86_64_RELATIVE relocation whose addend starts a function."""
        s, out = self.t.secs[".rela.dyn"], set()
        for at in range(s["offset"], s["offset"] + s["size"], 24):
            offset, info, addend = struct.unpack_from("<QQq", self.t.data, at)
            if offset in slots and info == 8 and addend in self.t.fdes:
                out.add(offset)
        return out

    def lsda(self, start, size):
        fde = self.t.fdes[start]
        at = fde["fde"] + LSDA + i32(fde["program"], 1)
        check(self.low <= at <= self.high - size, "LSDA inside .gcc_except_table")
        return at, self.t.data[self.off + at:self.off + at + size]

    def compare(self, row):
        start, fde = int(row["start"], 16), self.t.fdes[int(row["start"], 16)]
        cie, mine, lsda = self.t.cies[fde["cie"]], bytes.fromhex(row["cie"]), bytes.fromhex(row["lsda"])
        mask = slice(PERSONALITY, PERSONALITY + 4)
        at, table = self.lsda(start, len(lsda))
        return dict(range=fde["range"] == row["size"] == row["fde_range"],
                    cie=cie[:mask.start] + cie[mask.stop:] == mine[:mask.start] + mine[mask.stop:],
                    personality=fde["cie"] + PERSONALITY + i32(cie, PERSONALITY) == self.rust,
                    program=fde["program"][:1] == b"\x04" and fde["program"][5:] == linked_program(row),
                    lsda=table == lsda, hdr_entry=self.t.table.get(start) == fde["fde"])

    def controls(self, rows):
        """Every wrong record must be rejected."""
        n = dict(other_program=0, other_lsda=0, flipped_program=0, flipped_lsda=0, longer_range=0)

        def reject(row, key, field, value):
            check(not self.compare(dict(row, **{field: value}))[key], f"{row['start']} accepted a wrong {field}")

        def flips(text):
            data = bytes.fromhex(text)
            for i in range(len(data.rstrip(b"\0"))):
                yield (data[:i] + bytes([data[i] ^ 1]) + data[i + 1:]).hex()
        for row in rows:
            for other in {linked_program(r) for r in rows} - {linked_program(row)}:
                reject(dict(row, last_in_object=False), "program", "program", other.hex())
                n["other_program"] += 1
            for other in {r["lsda"] for r in rows} - {row["lsda"]}:
                reject(row, "lsda", "lsda", other)
                n["other_lsda"] += 1
            for name in ("program", "lsda"):
                for wrong in flips(row[name]):
                    reject(row, name, name, wrong)
                    n["flipped_" + name] += 1
            reject(row, "range", "fde_range", row["size"] + 1)
            n["longer_range"] += 1
        return n


def call_sites(lsda):
    """(start, length, landing pad, action) rows of one LSDA."""
    data = bytes.fromhex(lsda)
    check(data[0] == 0xff and data[1] in (0xff, 0x9b), "LSDA header")
    at = 2 if data[1] == 0xff else uleb(data, 2)[1]
    check(data[at] == 1, "uleb128 call sites")
    length, at = uleb(data, at + 1)
    end, rows = at + length, []
    while at < end:
        row = []
        for _ in range(4):
            value, at = uleb(data, at)
            row.append(value)
        rows.append(tuple(row))
    check(at == end, "call-site table")
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    for flag in ("--check", "--rebuild", "--write"):
        mode.add_argument(flag, action="store_true")
    args = ap.parse_args()
    path = HERE / "records.json"
    if not args.check:
        rows = compile_records()
        if args.write:
            path.write_text(json.dumps(dict(target_sha256="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
                                            windows=rows), indent=1) + "\n")
        check(json.loads(path.read_bytes())["windows"] == rows, "rebuild differs from records.json")
    rows, records = json.loads(path.read_bytes())["windows"], Records()
    for row in rows:
        result = records.compare(row)
        print(row["start"], row["size"], " ".join(f"{k}={v}" for k, v in result.items()),
              f"call_sites={len(call_sites(row['lsda']))} lsda_bytes={len(row['lsda']) // 2} last={row['last_in_object']}")
        check(all(result.values()), row["start"])
    print(f"PASS {len(rows)} windows, {sum(r['size'] for r in rows)} code bytes,",
          f"{sum(len(linked_program(r)) for r in rows)} program bytes, {sum(len(r['lsda']) // 2 for r in rows)} LSDA bytes;",
          "rejected", json.dumps(records.controls(rows)))


if __name__ == "__main__":
    main()
