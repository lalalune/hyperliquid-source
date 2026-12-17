#!/usr/bin/env python3
"""Static #115 comparison of consensus derive(Serialize) bodies for serde_json::value::Serializer.
Only cargo/rustc run (repo-vendored crates, offline, locked). The captured ELF is read, never executed;
the harness binary is built, never run."""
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
from byte_progress import compare
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BUILD = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"]
TARGETS = [
    dict(start=0x4ec8170, token="cons..RoundJail$GT$9serialize",
         name="derive(Serialize) for RoundJail {round, round_to_jailed_validators}"),
    dict(start=0x4ec9510, token="cons..OutMsgConcise$GT$9serialize", cases=9,
         name="derive(Serialize) for the 9-variant enum OutMsgConcise"),
    dict(start=0x4ec8350, token="cons..S1$GT$9serialize",
         name="derive(Serialize) for the consensus struct {round, last_vote_round, last_commit_round, qc_round, jailed_validators}"),
    dict(start=0x4ec8580, token="cons..S2$GT$9serialize",
         name="derive(Serialize) for the consensus struct {hardfork, round, certified_parent_round, committed_round, block_hash, signers}"),
    dict(start=0x4ec87d0, token="cons..S3$GT$9serialize",
         name="derive(Serialize) for the consensus struct {round, high_qc_round, hardfork, validator_to_attested_round}"),
    dict(start=0x4ec9310, token="cons..S4$GT$9serialize",
         name="derive(Serialize) for the consensus struct {prev_round, round, reason}"),
    dict(start=0x4ec9970, token="cons..S5$GT$9serialize",
         name="derive(Serialize) for the consensus struct {validator, round, hardfork, high_qc_round}"),
    dict(start=0x4ec9b90, token="cons..S6$GT$9serialize",
         name="derive(Serialize) for the consensus struct {round, time, txs, proof_len, txs_len}"),
]
EXPECT = {
    "Serializer$GT$13serialize_map": 0x5c558a0,
    "SerializeStruct$GT$3end": 0x5c55a00,
    "_rjem_sdallocx": 0x635de30,
    "drop_in_place$LT$serde_json..value..Value$GT$": 0x4e50b60,
    "drop_in_place$LT$serde_json..value..ser..SerializeMap$GT$": 0x4e51000,
    "drop_in_place$LT$serde_json..map..Map$LT$alloc..string..String$C$serde_json..value..Value$GT$$GT$": 0x4e4e020,
    "_Unwind_Resume": "_Unwind_Resume",
    "panic_in_cleanup": 0x1680cab,
}
SHAPE_EQUAL = dict()
MOVUPS = bytes.fromhex("0f10")


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Elf:
    def __init__(self, data):
        self.data = data
        check(data[:6] == b"\x7fELF\x02\x01", "ELF64 LE")
        self.s = dict((s["name"], s) for s in sections(data))
        self.syms = self.symbols() if ".symtab" in self.s else []
        self.slots = self.dynamic()

    def sec(self, name):
        s = self.s[name]
        return self.data[s["offset"]:s["offset"] + s["size"]]

    def read(self, va, n):
        for s in self.s.values():
            if (s["address"] and s["address"] <= va and va + n <= s["address"] + s["size"]
                    and s["name"] not in (".bss", ".tbss")):
                p = s["offset"] + va - s["address"]
                return self.data[p:p + n]
        raise ValueError(hex(va))

    def section_of(self, va):
        for s in self.s.values():
            if s["address"] and s["address"] <= va < s["address"] + s["size"]:
                return s["name"]
        return None

    @staticmethod
    def cstr(tab, off):
        return tab[off:tab.index(0, off)].decode()

    def symbols(self):
        sym, names = self.sec(".symtab"), self.sec(".strtab")
        out = []
        for off in range(0, len(sym), 24):
            name, info, _, ndx, val, size = struct.unpack_from("<IBBHQQ", sym, off)
            out.append((self.cstr(names, name), info & 15, val, size))
        return out

    def dynamic(self):
        dynsym, dynstr = self.sec(".dynsym"), self.sec(".dynstr")
        slots = dict()
        for rel in (".rela.dyn", ".rela.plt"):
            if rel not in self.s:
                continue
            for va, info, add in struct.iter_unpack("<QQq", self.sec(rel)):
                kind, idx = info & 0xffffffff, info >> 32
                name = self.cstr(dynstr, struct.unpack_from("<I", dynsym, idx * 24)[0]) if idx else None
                slots[va] = (kind, name, add)
        return slots

    def func_at(self, va):
        hit = sorted(set(n for n, k, v, s in self.syms if k == 2 and v == va and s))
        return hit[0] if hit else None

    def plt_name(self, va):
        code = self.read(va, 16)
        i = code.find(b"\xff\x25")
        check(i >= 0, ("plt entry", hex(va)))
        slot = va + i + 6 + struct.unpack_from("<i", code, i + 2)[0]
        return self.slots[slot][1]


def build():
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=str(Path(tmp) / "target"))
        for k in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS"):
            env.pop(k, None)
        subprocess.run(BUILD, cwd=HERE / "harness", env=env, check=True)
        return (Path(tmp) / "target/release/msg").read_bytes()


def function(elf, token, size):
    m = [(n, v, s) for n, k, v, s in elf.syms if k == 2 and token in n and s == size]
    check(len(m) == 1, (token, size, m))
    return m[0]


def relocs(elf, va, n):
    out = []
    for off, info, add in struct.iter_unpack("<QQq", elf.sec(".rela.text")):
        if va <= off < va + n:
            name, kind, value, _ = elf.syms[info >> 32]
            out.append(dict(offset=off - va, type=info & 0xffffffff, width=4, addend=add,
                            symbol=name if kind != 3 else "section+%d" % add, section_relative=kind == 3))
    return sorted(out, key=lambda r: r["offset"])


def pc_dest(va, body, off):
    return va + off + 4 + struct.unpack_from("<i", body, off)[0]


def length_after(body, off):
    pats = (bytes.fromhex("41b9"),) if body[off - 3:off] == bytes.fromhex("4c8d05") else (bytes.fromhex("ba"),)
    for pat in pats:
        i = body.find(pat, off + 4)
        if 0 <= i - (off + 4) < 16:
            return struct.unpack_from("<I", body, i + len(pat))[0]
    return None


def jump_table(target, elf, tva, hva, td, hd, n, cases):
    """Relative jump table: every entry must land inside the function at the same offset on both sides."""
    if not cases:
        return None
    try:
        te = [td + struct.unpack_from("<i", target.read(td + 4 * i, 4))[0] - tva for i in range(cases)]
        he = [hd + struct.unpack_from("<i", elf.read(hd + 4 * i, 4))[0] - hva for i in range(cases)]
    except ValueError:
        return None
    if not all(0 < e < n for e in te + he):
        return None
    check(te == he, ("jump table entries", te, he))
    return te


def pointer(elf, slot):
    kind, name, add = elf.slots.get(slot, (None, None, None))
    check(kind == 8, ("relocated pointer", hex(slot)))
    return add


def file_suffix(path):
    for key in ("/library/", "vendor/"):
        if key in path:
            return path.split(key, 1)[1]
    check(False, ("unrecognised source path", path))


def location(target, elf, td, hd):
    """core::panic::Location: (file ptr, file len, line, column); same crate-relative file suffix, line and column."""
    out = []
    for e, va in ((target, td), (elf, hd)):
        n, line, col = struct.unpack("<QII", e.read(va + 8, 16))
        path = e.read(pointer(e, va), n).decode()
        out.append((file_suffix(path), line, col))
    check(out[0] == out[1], ("Location", out))
    return "%s:%d:%d" % out[0]


def constant16(target, elf, td, hd):
    """16 loaded bytes: plain bytes must be equal; a relocated pointer slot must be relocated on both sides
    and point at equal 16-byte data (the hashbrown empty control group)."""
    out = []
    for k in (0, 8):
        tp, hp = target.slots.get(td + k), elf.slots.get(hd + k)
        if tp is None and hp is None:
            tb, hb = target.read(td + k, 8), elf.read(hd + k, 8)
            check(tb == hb, ("constant bytes", hex(td + k), tb.hex(), hb.hex()))
            out.append("+%d bytes %s" % (k, tb.hex()))
        else:
            check(tp is not None and hp is not None and tp[0] == 8 and hp[0] == 8, ("pointer slot", hex(td + k)))
            tb, hb = target.read(tp[2], 16), elf.read(hp[2], 16)
            check(tb == hb, ("pointee bytes", hex(tp[2]), tb.hex(), hb.hex()))
            out.append("+%d relocated pointer to %#x (16 B %s, equal to the harness pointee)" % (k, tp[2], tb.hex()))
    return "; ".join(out)


def normalized(elf, va, n):
    """Capstone listing with in-function branches as offsets and every other branch/RIP reference absolute."""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    out = []
    for i in md.disasm(elf.read(va, n), va):
        s = i.mnemonic + " " + i.op_str
        if i.group(capstone.CS_GRP_JUMP) or i.group(capstone.CS_GRP_CALL):
            try:
                d = int(i.op_str, 16)
                s = i.mnemonic + " " + (("+%d" % (d - va)) if va <= d < va + n else hex(d))
            except ValueError:
                pass
        for op in i.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                s = i.mnemonic + " ripref " + hex(i.address + i.size + op.mem.disp)
        out.append(s)
    return out


def twins(target, fde_ends, a, b):
    """Two #115 functions are identical-code twins: same FDE length and the same normalized listing."""
    na, nb = fde_ends[a] - a, fde_ends[b] - b
    return na == nb and normalized(target, a, na) == normalized(target, b, nb)


def code_meaning(elf, dest, fde_starts, is_target):
    """Name (harness) or address (target) of a code destination; PLT entries resolve to the imported name."""
    if elf.section_of(dest) in (".plt", ".plt.sec"):
        return elf.plt_name(dest)
    if is_target:
        check(dest in fde_starts, ("target code destination is not an FDE start", hex(dest)))
        return dest
    name = elf.func_at(dest)
    check(name, ("harness destination has no function symbol", hex(dest)))
    return name


def got_meaning(elf, slot, fde_starts, is_target):
    kind, name, add = elf.slots[slot]
    if kind == 8:
        return code_meaning(elf, add, fde_starts, is_target)
    check(kind in (6, 7) and name, ("GOT slot", hex(slot), kind))
    return name


def decode(target, elf, tva, hva, actual, body, rel, pairs, fde_ends, cases=0):
    fde_starts = set(fde_ends)
    """Decode every relocation field on both sides and require the same meaning."""
    notes = []
    for r in rel:
        off = r["offset"]
        td, hd = pc_dest(tva, actual, off), pc_dest(hva, body, off)
        if body[off - 1] in (0xE8, 0xE9):
            tm = code_meaning(target, td, fde_starts, True)
            hm = code_meaning(elf, hd, fde_starts, False)
            kind = "call" if body[off - 1] == 0xE8 else "jmp"
        elif body[off - 2:off] in (b"\xff\x15", b"\xff\x25") or r["type"] == 9:
            tm = got_meaning(target, td, fde_starts, True)
            hm = got_meaning(elf, hd, fde_starts, False)
            kind = "GOT"
        elif body[off - 3:off - 1] == MOVUPS:
            notes.append("+%d movups load %#x: %s" % (off, td, constant16(target, elf, td, hd)))
            continue
        elif body[off - 2] == 0x8D and length_after(body, off) is None:
            table = jump_table(target, elf, tva, hva, td, hd, len(actual), cases)
            if table is not None:
                notes.append("+%d lea jump table %#x: %d entries -> function offsets %s, equal to the harness table"
                             % (off, td, cases, table))
                continue
            loc = location(target, elf, td, hd)
            notes.append("+%d lea Location %#x: %s, same file suffix, line and column as the harness" % (off, td, loc))
            continue
        elif body[off - 2] == 0x8D:
            n = length_after(body, off)
            check(n is not None, ("data reference without a following length", off))
            ts, hs = target.read(td, n), elf.read(hd, n)
            check(ts == hs, ("string bytes", off, ts, hs))
            notes.append("+%d lea %#x = %r (%d B), same bytes as the harness string" % (off, td, ts.decode(), n))
            continue
        else:
            check(False, ("unexpected relocation", r))
        seen = pairs.setdefault(hm, [tm])
        if tm not in seen:
            check(isinstance(tm, int) and all(isinstance(x, int) and twins(target, fde_ends, x, tm) for x in seen),
                  ("one harness destination maps to two #115 destinations that are not twins", hm, tm, seen))
            seen.append(tm)
            notes.append("+%d %#x is an identical-code twin of %s (same FDE length and normalized listing)"
                         % (off, tm, ", ".join("%#x" % x for x in seen[:-1])))
        back = [h for h, t in pairs.items() if tm in t]
        check(len(back) == 1, ("two harness destinations map to one #115 destination", back))
        short = hm.split("17h")[0]
        exp = [v for k, v in EXPECT.items() if k in short]
        if exp:
            check(exp[0] == tm, ("expected destination", short, tm))
        tdesc = tm if isinstance(tm, str) else "%#x" % tm
        notes.append("+%d %s #115 %s = harness %s%s" % (off, kind, tdesc, short[:110], " (expected)" if exp else ""))
    return notes


def shape_check(target, elf, fde_ends, pairs):
    """The harness function each listed #115 callee is paired with must itself be relocation-qualified equal."""
    out = []
    for tva, token in SHAPE_EQUAL.items():
        tn = fde_ends[tva] - tva
        names = [h for h, t in pairs.items() if tva in t]
        check(len(names) == 1 and token in names[0], ("paired callee", hex(tva), names))
        cands = [(n, v, s) for n, k, v, s in elf.syms if k == 2 and n == names[0] and s]
        check(len(cands) == 1 and cands[0][2] == tn, ("shape-equal callee size", token, cands))
        n, v, s = cands[0]
        fields = [dict(offset=r["offset"], type=r["type"], width=4, addend=r["addend"]) for r in relocs(elf, v, s)]
        res = compare(elf.read(v, s), target.read(tva, tn), fields)
        check(res["relocation_qualified"], ("callee body", hex(tva), res))
        out.append("callee %#x (%d B): harness %s is relocation-qualified equal, %d/%d non-relocation bytes"
                   % (tva, tn, n.split("17h")[0][:80], res["equal_non_relocation_bytes"], res["non_relocation_bytes"]))
    return out


def main():
    target = Elf((ROOT / "artifacts/node/115/hl-node").read_bytes())
    check(sha(target.data) == SHA, "node 115 SHA-256")
    fde_ends = dict((f["start"], f["end"]) for f in eh_frame_records(target.data)[1])
    fde_starts = set(fde_ends)
    elf, elf2 = Elf(build()), Elf(build())
    pairs, records, archive = dict(), [], b""
    for t in TARGETS:
        tva = t["start"]
        actual = target.read(tva, fde_ends[tva] - tva)
        print("#115 FDE %#x..%#x (%d B): %s" % (tva, fde_ends[tva], len(actual), t["name"]))
        name, va, size = function(elf, t["token"], len(actual))
        body = elf.read(va, size)
        n2, va2, s2 = function(elf2, t["token"], len(actual))
        check(elf2.read(va2, s2) == body, "two cargo builds differ in the function body")
        rel = relocs(elf, va, size)
        check([(r["offset"], r["type"]) for r in relocs(elf2, va2, s2)] == [(r["offset"], r["type"]) for r in rel],
              "two builds differ in relocations")
        print("harness %s at %#x, %d B" % (name, va, size))
        fields = [dict(offset=r["offset"], type=r["type"], width=4, addend=r["addend"]) for r in rel]
        result = compare(body, actual, fields)
        check(result["relocation_qualified"], result)
        masked = set(o for r in fields for o in range(r["offset"], r["offset"] + 4))
        for i in range(len(body)):
            bad = bytearray(body)
            bad[i] ^= 1
            check(compare(bytes(bad), actual, fields)["relocation_qualified"] == (i in masked), ("mutation", i))
        print("mutation controls: %d single-bit flips; only the %d relocation-field bytes are tolerated"
              % (len(body), len(masked)))
        notes = decode(target, elf, tva, va, actual, body, rel, pairs, fde_ends, t.get("cases", 0))
        for n in notes:
            print("  " + n)
        archived = bytearray(body)
        for o in masked:
            archived[o] = 0
        archived = bytes(archived)
        arch_fields = [dict(f, addend=0 if r["section_relative"] else f["addend"]) for f, r in zip(fields, rel)]
        arch = compare(archived, actual, arch_fields)
        check(arch["relocation_qualified"] and arch["equal_non_relocation_bytes"] == result["equal_non_relocation_bytes"],
              "archived comparison")
        print("%#x: non-relocation %d/%d equal, %d relocation fields, relocation-qualified; archived body %s" % (
            tva, result["equal_non_relocation_bytes"], result["non_relocation_bytes"], len(rel), sha(archived)))
        records.append(dict(name=t["name"], start=tva, end=tva + len(actual), source_symbol=name.split("17h")[0],
                            source_offset=len(archive), source_body_sha256=sha(archived),
                            target_body_sha256=sha(actual), destinations=notes, comparison=arch,
                            relocations=arch_fields))
        archive += archived
    for line in shape_check(target, elf, fde_ends, pairs):
        print(line)
    harness = dict((str(p.relative_to(HERE)), sha(p.read_bytes()))
                   for p in sorted((HERE / "harness").rglob("*")) if p.is_file())
    doc = dict(target_sha256=SHA, build=BUILD,
               profile=("release, lto=thin, codegen-units=16, opt-level 3 with opt-level 2 for the model crate, "
                        "overflow-checks; tikv-jemallocator 0.6.0 global allocator; serde 1.0.229, serde_json 1.0.154 "
                        "(preserve_order, raw_value, unbounded_depth), indexmap 2.7.1, hashbrown 0.15.2 (inline-more); "
                        "all crates repo-vendored"),
               harness_sha256=harness, records=records)
    outputs = dict([("records.json", (json.dumps(doc, indent=2) + "\n").encode()), ("bodies.bin", archive)])
    for fname, blob in outputs.items():
        if sys.argv[1:] == ["--write"]:
            (HERE / fname).write_bytes(blob)
        check((HERE / fname).read_bytes() == blob, fname)
    print("PASS %d windows, %d B, two builds, every relocation destination decoded on both sides, mutation controls"
          % (len(records), len(archive)))


if __name__ == "__main__":
    main()
