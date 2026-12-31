"""Compare whole #115 FDEs with bodies compiled from model/ (Rust 1.95.0, no bytes taken from the target): wave 32 U256 percent map.

  python3 -B verify.py --check               re-derive records.json from the committed compiled bodies
  python3 -B verify.py --build DIR --check   also compile model/ in DIR and require the same bodies, operand
                                             pairing and LSDA call-site tables
  python3 -B verify.py --build DIR --write   refresh bodies.bin and records.json from that build
The captured ELF is read as data only. Relocation fields of the compiled bodies are zeroed and never filled in.
"""
import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

import capstone
from capstone.x86 import X86_OP_MEM, X86_REG_RIP

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Elf:
    def __init__(self, path):
        self.path, self.data = path, Path(path).read_bytes()
        phoff, = struct.unpack_from("<Q", self.data, 0x20)
        count, = struct.unpack_from("<H", self.data, 0x38)
        self.loads = []
        for i in range(count):
            kind, _, offset, vaddr, _, filesz, _, _ = struct.unpack_from("<IIQQQQQQ", self.data, phoff + 56 * i)
            if kind == 1:
                self.loads.append((vaddr, offset, filesz))
        self.fdes = dict((r["start"], r) for r in fde_extents.eh_frame_records(self.data)[1])

    def read(self, va, size):
        for vaddr, offset, filesz in self.loads:
            if vaddr <= va < vaddr + filesz:
                return self.data[offset + va - vaddr:offset + min(va - vaddr + size, filesz)]
        raise KeyError(hex(va))

    def call_sites(self, start):
        """LSDA call-site rows: range start, length, landing pad, action."""
        lsda = self.fdes[start].get("lsda")
        if not lsda:
            return None
        d, p = self.read(lsda, 4096), 2

        def uleb(p):
            r = s = 0
            while True:
                b = d[p]
                p += 1
                r |= (b & 0x7f) << s
                s += 7
                if b < 0x80:
                    return r, p
        require(d[0] == 0xff, "LPStart encoding")
        if d[1] != 0xff:
            _, p = uleb(p)
        require(d[p] == 1, "call-site encoding")
        n, p = uleb(p + 1)
        end, rows = p + n, []
        while p < end:
            row = []
            for _ in range(4):
                v, p = uleb(p)
                row.append(v)
            rows.append(row)
        return rows


def fields(code, base):
    """Four-byte PC-relative operand fields that leave the function: (offset, kind, destination)."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    rows, covered = [], 0
    for i in md.disasm(code, base):
        off = i.address - base
        covered += i.size
        if i.mnemonic == "call" or i.mnemonic.startswith("j"):
            if i.op_str.startswith("0x"):
                dest = int(i.op_str, 16)
                if not base <= dest < base + len(code):
                    require(i.size >= 5, "short branch leaves the function")
                    rows.append((off + i.size - 4, "branch", dest))
                continue
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                rows.append((off + i.encoding.disp_offset, "rip", i.address + i.size + op.mem.disp))
    require(covered == len(code), "disassembly does not cover the body")
    return rows


def field_bytes(rows):
    return set(k for row in rows for k in range(row[0], row[0] + 4))


def zeroed(code, rows):
    out = bytearray(code)
    for k in field_bytes(rows):
        out[k] = 0
    return bytes(out)


def compare(target, start, size, body, body_offset):
    """Whole-FDE comparison of one target address with a compiled body whose relocation fields are zero."""
    require(start in target.fdes and target.fdes[start]["end"] - start == size, "not a whole FDE: " + hex(start))
    code = target.read(start, size)
    rows = fields(code, start)
    require(len(body) == size, "length differs at " + hex(start))
    mask = field_bytes(rows)
    outside = [k for k in range(size) if k not in mask and code[k] != body[k]]
    require(not outside, "non-relocation bytes differ at %s: %s" % (hex(start), outside[:8]))
    require(all(body[k] == 0 for k in mask), "relocation field not zero")
    return dict(
        start=start, end=start + size, source_offset=body_offset,
        target_body_sha256=sha(code), source_body_sha256=sha(body),
        bytes=size, relocation_bytes=len(mask), non_relocation_bytes=size - len(mask), non_relocation_differences=0,
        relocations=[dict(offset=off, type=4 if kind == "branch" else 2, addend=-4, width=4) for off, kind, _ in rows],
        target_destinations=[hex(dest) for _, _, dest in rows])


def plain(name):
    return re.sub(r"(17h[0-9a-f]+E)?([.]llvm[.][0-9]+)?$", "", name)


class Model(Elf):
    def __init__(self, path):
        super().__init__(path)
        self.at, self.named, self.slots = dict(), dict(), dict()
        for line in subprocess.run(["nm", "-S", str(path)], check=True, capture_output=True, text=True).stdout.splitlines():
            p = line.split()
            if len(p) < 3:
                continue
            self.at.setdefault(int(p[0], 16), []).append(plain(p[-1]))
            if len(p) == 4:
                self.named.setdefault(p[3], (int(p[0], 16), int(p[1], 16)))
        for line in subprocess.run(["readelf", "-rW", str(path)], check=True, capture_output=True, text=True).stdout.splitlines():
            p = line.split()
            if len(p) >= 4 and p[2] == "R_X86_64_RELATIVE":
                self.slots[int(p[0], 16)] = int(p[3], 16)
            elif len(p) >= 5 and p[2] == "R_X86_64_GLOB_DAT":
                self.slots[int(p[0], 16)] = p[4].split("@")[0]
        plt = subprocess.run(["objdump", "-d", "-j", ".plt", str(path)], capture_output=True, text=True).stdout
        for m in re.finditer(r"^([0-9a-f]+) <([^>@]+)@plt>:", plt, re.M):
            self.at.setdefault(int(m.group(1), 16), []).append(m.group(2))

    def symbol(self, pattern, size):
        hit = sorted(set(v for n, v in self.named.items() if v[1] == size and re.search(pattern, n)))
        require(len(hit) >= 1, "model symbol %s (%d bytes): no hit" % (pattern, size))
        # rustc may emit one drop glue more than once (same type, several codegen units); every instance
        # must then compile to the same bytes outside relocation fields, and the lowest address is used.
        bodies = set(zeroed(self.read(at, size), fields(self.read(at, size), at)) for at, _ in hit)
        require(len(bodies) == 1, "model symbol %s (%d bytes): %d hits with different bodies" % (pattern, size, len(hit)))
        return hit[0]

    def destination(self, dest):
        if dest in self.slots:
            s = self.slots[dest]
            return "slot " + (sorted(self.at.get(s, [hex(s)]))[0] if isinstance(s, int) else s)
        return sorted(self.at.get(dest, ["unnamed"]))[0]


def build_models(directory, units):
    out = dict()
    for n in units:
        env = dict(os.environ, CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(n))
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--target-dir", "%s/units-%d" % (directory, n)],
                       cwd=PACKET / "model", env=env, check=True)
        out[n] = Model("%s/units-%d/release/m" % (directory, n))
    return out


def same_body(target, a, b):
    """Two target functions are copies of one body: whole FDEs of equal length, equal outside relocation fields."""
    if a not in target.fdes or b not in target.fdes:
        return False
    size = target.fdes[a]["end"] - a
    if target.fdes[b]["end"] - b != size:
        return False
    ca, cb = target.read(a, size), target.read(b, size)
    ra, rb = fields(ca, a), fields(cb, b)
    return [r[0] for r in ra] == [r[0] for r in rb] and zeroed(ca, ra) == zeroed(cb, rb)


def pairs(record, model_dests, name, target):
    """Each target destination must pair with one model address, and each model address with one destination,
    except that one model symbol may stand for several target copies of the same body (drop glue that rustc
    emitted once per codegen unit); those copies are listed in record["duplicate_destinations"]."""
    table, back = dict(), dict()
    for dest, at in zip(record["target_destinations"], model_dests):
        require(table.setdefault(dest, at) == at, "a destination pairs with two symbols at " + hex(record["start"]))
        first = back.setdefault(at, dest)
        if first != dest:
            require(same_body(target, int(first, 16), int(dest, 16)),
                    "a symbol pairs with two different destinations at " + hex(record["start"]))
            record.setdefault("duplicate_destinations", []).append([first, dest])
    out, used = dict(), dict()
    for dest, at in table.items():
        n = name(at) if back[at] == dest else name(at) + " (copy of " + back[at] + ")"
        used[n] = used.get(n, 0) + 1
        out[dest] = n if used[n] == 1 else "%s (instance %d)" % (n, used[n])
    return out


def derive(functions, bodies, models=None):
    target = Elf(TARGET)
    require(sha(target.data) == TARGET_SHA256, "target SHA-256")
    blob, records = bytearray(), []
    for f in functions:
        size = f["bytes"]
        body = bodies[len(blob):len(blob) + size] if bodies else None
        if models:
            model = models[f["codegen_units"]]
            at, _ = model.symbol(f["symbol"], size)
            code = model.read(at, size)
            rows = fields(code, at)
            fresh = zeroed(code, rows)
            require(body is None or fresh == body, "fresh body differs: " + f["role"])
            body, dests = fresh, [dest for _, _, dest in rows]
        for a in f["addresses"]:
            r = compare(target, int(a["start"], 16), size, body, len(blob))
            r.update(a, start=r["start"], role=f["role"], rust_type=f["rust_type"], codegen_units=f["codegen_units"])
            if models:
                require([x[0] for x in rows] == [x["offset"] for x in r["relocations"]], "relocation offsets differ")
                r["operand_pairs"] = pairs(r, dests, model.destination, target)
                sites = model.call_sites(at)
                r["lsda_call_sites"] = None if sites is None else len(sites)
                r["lsda_equal"] = sites == target.call_sites(r["start"])
            records.append(r)
        blob += body
    return bytes(blob), records, target


def survey(functions, directory):
    """For each unit count, say whether a model symbol of each role equals every listed address outside relocation fields."""
    target = Elf(TARGET)
    for n in (1, 2, 3, 4, 5, 6, 8, 16):
        model = build_models(directory, [n])[n]
        for f in functions:
            sizes, good = sorted(set(v[1] for s, v in model.named.items() if re.search(f["symbol"], s))), 0
            for at in set(v[0] for s, v in model.named.items() if v[1] == f["bytes"] and re.search(f["symbol"], s)):
                code = model.read(at, f["bytes"])
                try:
                    for a in f["addresses"]:
                        compare(target, int(a["start"], 16), f["bytes"], zeroed(code, fields(code, at)), 0)
                    good += 1
                except ValueError:
                    pass
            print("units %2d" % n, "equal " if good else "DIFFERS", f["role"], "| target", f["bytes"], "| model sizes", sizes or "inlined")


def controls(records, blob, target):
    """Flip one bit of every compiled byte outside the relocation fields; each change must show up as a difference."""
    rejected = 0
    for r in records:
        body = blob[r["source_offset"]:r["source_offset"] + r["bytes"]]
        mask, code = field_bytes([(x["offset"],) for x in r["relocations"]]), target.read(r["start"], r["bytes"])
        rejected += sum(body[k] ^ 1 != code[k] for k in range(len(body)) if k not in mask)
    require(rejected == sum(r["non_relocation_bytes"] for r in records), "a changed byte was accepted")
    return rejected


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--build", metavar="DIR")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", action="store_true")
    g.add_argument("--write", action="store_true")
    g.add_argument("--survey", action="store_true", help="build every unit count in --build DIR and list which bodies match")
    args = ap.parse_args()
    functions = json.loads((PACKET / "functions.json").read_text())
    if args.survey:
        require(args.build, "--survey needs --build")
        return survey(functions, os.path.abspath(args.build))
    units = sorted(set(f["codegen_units"] for f in functions))
    models = build_models(os.path.abspath(args.build), units) if args.build else None
    require(not args.write or models, "--write needs --build")
    blob, records, target = derive(functions, None if args.write else (PACKET / "bodies.bin").read_bytes(), models)
    if args.write:
        doc = dict(target_sha256=TARGET_SHA256, toolchain="rustc 1.95.0 (59807616e 2026-04-14)", records=records)
        (PACKET / "bodies.bin").write_bytes(blob)
        (PACKET / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
    stored = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_225_0304)["records"]
    require(len(stored) == len(records), "record count")
    for a, b in zip(stored, records):
        require(all(a.get(k) == v for k, v in b.items()), "record differs at " + hex(b["start"]))
    rejected = controls(records, blob, target)
    for r in stored:
        print(hex(r["start"]), r["bytes"], "bytes,", r["relocation_bytes"], "in relocation fields, 0 other differences,",
              len(r["operand_pairs"]), "destinations paired, LSDA", "equal" if r["lsda_equal"] else "DIFFERENT",
              "|", r["role"], "|", r["component"], r.get("dependency", "first-party"))
    print("PASS %d FDEs, %d bytes, %d outside relocation fields, %d changed-byte controls rejected, build: %s" % (
        len(records), sum(r["bytes"] for r in records), sum(r["non_relocation_bytes"] for r in records), rejected,
        "fresh, units %s" % units if models else "not run"))


if __name__ == "__main__":
    main()
