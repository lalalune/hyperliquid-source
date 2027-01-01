#!/usr/bin/env python3
"""RE-009 #3910: base::fu copy_file (0x1505de0) and the two callees it shares with
ensure_dirs / sleep_retry, compared with node #115.

  verify.py                 recheck records.json and rebuilt.bin against the target (no build)
  verify.py --generate DEPS read a fresh build (build.sh output), write rebuilt.bin and records.json
  verify.py --object DEPS   check that a fresh build equals rebuilt.bin and the recorded relocations

Every claim printed here is re-derived from artifacts/node/115/hl-node. Static analysis only. MIT.
"""
import argparse, glob, hashlib, json, os, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
from elf_index import sections  # noqa: E402

def _strict_object_pairs_262_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



TARGET = os.path.join(ROOT, "artifacts/node/115/hl-node")
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BIN, OUT = os.path.join(HERE, "rebuilt.bin"), os.path.join(HERE, "records.json")
# name, symbol fragment of the rebuilt section, target FDE start, end
FUNCS = [
    ("copy_file", "4base2fu9copy_file17h", 0x1505DE0, 0x1505F8F),
    ("ensure_dirs", "4base2fu11ensure_dirs17h", 0x15020F0, 0x15021C2),
    ("sleep_retry::<copy_file closure>", "4base11sleep_retry11sleep_retry17h", 0x15612A0, 0x156152E),
]
# symbol fragment of a relocation -> node #115 address it must reach (directly, or through a
# .rela.dyn RELATIVE GOT slot). Addresses are the starts of the callees in the target.
DEST = {
    "DoubleEndedIterator9next_back": 0x5CAB560,
    "10Components7as_path": 0x5C8E8C0,
    "8converts9from_utf8": 0x16815E0,
    "4base2fu6is_dir17h": 0x1500A60,
    "4base2fu7is_file17h": 0x1500D20,
    "10DirBuilder7__create": 0x5C8F4C0,
    "ensure_dirs28_$u7b$$u7b$closure": 0x1500B90,
    "11sleep_retry11sleep_retry17h": 0x15612A0,
    "core..fmt..Display$GT$3fmt17h39833b707da60182E": 0x15EBBA0,
    "LimitedDisplay$LT$T$GT$$u20$as$u20$core..fmt..Display": 0x14CE760,
    "6format12format_inner": 0x141E3A0,
    "anyhow..Error$GT$3msg17h": 0x14CBDD0,
    "3sys2fs4copy": 0x5C9BD10,
    "From$LT$E$GT$$u20$for$u20$anyhow..Error$GT$4from": 0x14CC980,
    "21duration_from_seconds17h": 0x15ED960,
    "core..fmt..Debug$GT$3fmt17h136456aeb9ba7604E": 0x15EAE30,
    "Display$u20$for$u20$anyhow..Error$GT$3fmt": 0x1457050,
    "16panic_in_cleanup": 0x1680CAB,
    "13assert_failedllECs": 0x5C754DA,
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def objects(deps):
    from elftools.elf.elffile import ELFFile
    for path in sorted(glob.glob(os.path.join(deps, "*.rcgu.o"))):
        with open(path, "rb") as f:
            if f.read(4) != b"\x7fELF":
                continue
            f.seek(0)
            elf = ELFFile(f)
            symtab = elf.get_section_by_name(".symtab")
            for sec in elf.iter_sections():
                if not (sec.name.startswith(".text") and any(p in sec.name for _, p, _, _ in FUNCS)):
                    continue
                rels, rs = [], elf.get_section_by_name(".rela" + sec.name)
                for r in (rs.iter_relocations() if rs else []):
                    sym = symtab.get_symbol(r["r_info_sym"])
                    ds = elf.get_section(sym["st_shndx"]) if isinstance(sym["st_shndx"], int) else None
                    name = sym.name or ds.name
                    rec = {"offset": r["r_offset"], "type": r["r_info_type"], "addend": r["r_addend"], "symbol": name}
                    if "anon." in name and ds and not elf.get_section_by_name(".rela" + ds.name):
                        at = sym["st_value"] + (r["r_addend"] + 4 if not sym.name else 0)
                        size = sym["st_size"] or len(ds.data()) - at
                        rec["rodata_hex"] = ds.data()[at:at + size].hex()
                    rels.append(rec)
                yield sec.name, sec.data(), sorted(rels, key=lambda r: r["offset"])


class Target:
    def __init__(self):
        self.data = open(TARGET, "rb").read()
        self.secs = {s["name"]: s for s in sections(self.data)}
        ds, st = self.secs[".dynsym"], self.secs[".dynstr"]
        self.rel, self.dat = {}, {}
        for name in (".rela.dyn", ".rela.plt"):
            s = self.secs[name]
            for pos in range(s["offset"], s["offset"] + s["size"], 24):
                o, info, add = struct.unpack_from("<QQq", self.data, pos)
                n = struct.unpack_from("<I", self.data, ds["offset"] + (info >> 32) * 24)[0]
                sym = self.data[st["offset"] + n:self.data.index(b"\0", st["offset"] + n)].decode()
                if info & 0xFFFFFFFF == 8:
                    self.rel[o] = add
                elif info & 0xFFFFFFFF in (6, 7):
                    self.dat[o] = sym
        p, self.plt = self.secs[".plt"], {}
        for a in range(p["address"], p["address"] + p["size"], 16):
            off = p["offset"] + a - p["address"]
            if self.data[off:off + 2] == b"\xff\x25":
                self.plt[a] = self.dat.get(a + 6 + struct.unpack_from("<i", self.data, off + 2)[0])

    def read(self, addr, n):
        for s in self.secs.values():
            if s["address"] and s["name"] != ".bss" and s["address"] <= addr < s["address"] + s["size"]:
                o = s["offset"] + addr - s["address"]
                return self.data[o:o + n]
        return None


def bind(t, start, tgt, r):
    """Resolve one relocation field of the rebuilt body against the target body."""
    field = struct.unpack_from("<i", tgt, r["offset"])[0]
    dest = start + r["offset"] + 4 + field
    if r["addend"] != -4 and "rodata_hex" not in r:
        dest -= r["addend"] + 4
    sym = r["symbol"]
    if "rodata_hex" in r:
        want = bytes.fromhex(r["rodata_hex"])
        base = dest - (r["addend"] + 4)  # a pointer past the start (e.g. a slice end) names the same constant
        return dest, t.read(base, len(want)) == want, "constant equal to the rebuilt object (%d B)" % len(want)
    if r["type"] == 9:
        if dest in t.dat:
            return dest, t.dat[dest] == sym, "GOT GLOB_DAT " + t.dat[dest]
        final = t.rel.get(dest)
        want = next((v for k, v in DEST.items() if k in sym), None)
        return dest, want is not None and final == want, "GOT RELATIVE -> %s" % (hex(final) if final else None)
    if dest in t.plt:
        return dest, t.plt[dest] == sym, "PLT stub " + str(t.plt[dest])
    want = next((v for k, v in DEST.items() if k in sym), None)
    if want is not None:
        return dest, dest == want, "direct"
    return dest, False, "unbound: relocated pointer (target %s)" % hex(dest)


def rsp_disp_only(tgt, body, start, diffs):
    """Every differing byte must be the 8-bit displacement of an %rsp-based operand in an
    instruction that otherwise decodes identically. Returns (instruction pairs, ok)."""
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    from capstone.x86 import X86_OP_MEM, X86_REG_RSP
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    a, b = list(md.disasm(tgt, start)), list(md.disasm(body, start))
    if [(i.address, i.size, i.mnemonic) for i in a] != [(i.address, i.size, i.mnemonic) for i in b]:
        return [], False
    pairs, ok = [], True
    for x, y in zip(a, b):
        off = x.address - start
        here = [d for d in diffs if off <= d < off + x.size]
        if not here:
            continue
        mems = [(o, p) for o, p in zip(x.operands, y.operands) if o.type == X86_OP_MEM]
        disp_at = off + x.disp_offset
        good = (x.disp_size == 1 and here == [disp_at] and len(mems) == 1
                and mems[0][0].mem.base == X86_REG_RSP == mems[0][1].mem.base)
        ok &= good
        pairs.append("%#x %s %s | rebuilt %s" % (x.address, x.mnemonic, x.op_str, y.op_str))
    return pairs, ok


def records(found, t):
    text = t.secs[".text"]
    out, pos = [], 0
    for (name, _, start, end), (sec, body, rels) in zip(FUNCS, found):
        tgt = t.data[text["offset"] + start - text["address"]:text["offset"] + end - text["address"]]
        masked = {i for r in rels for i in range(r["offset"], r["offset"] + 4)}
        diffs = [i for i in range(min(len(body), len(tgt))) if body[i] != tgt[i] and i not in masked]
        bound = []
        for r in rels:
            dest, ok, how = bind(t, start, tgt, r)
            bound.append(dict(r, destination=hex(dest), bound=ok, resolution=how))
        pairs, stack_only = rsp_disp_only(tgt, body, start, diffs) if diffs else ([], True)
        out.append({
            "name": name, "section": sec.split("17h")[0], "start": start, "end": end,
            "target_bytes": len(tgt), "rebuilt_bytes": len(body), "source_offset": pos,
            "source_body_sha256": sha(body), "target_body_sha256": sha(tgt),
            "raw_equal_bytes": sum(x == y for x, y in zip(body, tgt)), "masked_bytes": len(masked),
            "differences_outside_relocations": diffs, "unmasked_equal": len(body) == len(tgt) and not diffs,
            "differences_are_rsp_disp8_only": stack_only, "differing_instructions": pairs,
            "relocations_bound": sum(r["bound"] for r in bound), "relocations": bound})
        pos += len(body)
    return out


def select(deps, t):
    objs, found = list(objects(deps)), []
    for name, pat, start, end in FUNCS:
        hits = [o for o in objs if pat in o[0]]
        if len(hits) != 1:
            raise SystemExit("%s: %d rebuilt sections" % (name, len(hits)))
        found.append(hits[0])
    return found


def facts(t):
    """Target observations used by the README, independent of any build."""
    f = []
    got = {0x64E0950: 0x1500D20, 0x64E0928: 0x1500A60, 0x64E0938: 0x5CAB560, 0x64E09B0: 0x5C8E8C0,
           0x64DFCA8: 0x16815E0, 0x64E0940: 0x5C8F4C0, 0x64DF6E8: 0x141E3A0, 0x64E0A58: 0x1505DE0,
           0x64E0028: 0x15020F0, 0x64E11F8: 0x5C9BD10, 0x64E0F70: 0x15ED960}
    for slot, want in got.items():
        f.append(("GOT %#x RELATIVE %#x" % (slot, want), t.rel.get(slot) == want))
    f.append(("0x465a30 'copy_file' (9 B)", t.read(0x465A30, 9) == b"copy_file"))
    f.append(("0x465a18 f64 delays (1.0, 5.0, 30.0)", struct.unpack("<3d", t.read(0x465A18, 24)) == (1.0, 5.0, 30.0)))
    tpl = t.read(0x43FE7B, 40)
    f.append(("0x43fe7b template 'copy_file: source file ' {} ' doesn't exist'",
              tpl.startswith(b"\x17copy_file: source file \xc0\x0e doesn't exist")))
    code = t.read(0x1505EE0, 11)
    f.append(("0x1505ee0 r9d=3 then direct call 0x15612a0",
              code[:6] == b"\x41\xb9\x03\x00\x00\x00" and code[6] == 0xE8
              and 0x1505EEB + struct.unpack_from("<i", code, 7)[0] == 0x15612A0))
    call = t.read(0x446860A, 6)
    f.append(("0x446860a calls copy_file through GOT 0x64e0a58",
              call[:2] == b"\xff\x15" and 0x4468610 + struct.unpack_from("<i", call, 2)[0] == 0x64E0A58))
    return f


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate")
    ap.add_argument("--object")
    a = ap.parse_args()
    t = Target()
    if sha(t.data) != TARGET_SHA:
        raise SystemExit("target digest mismatch")
    if a.generate:
        found = select(a.generate, t)
        open(BIN, "wb").write(b"".join(f[1] for f in found))
        with open(OUT, "w") as fh:
            json.dump({"target_sha256": TARGET_SHA, "records": records(found, t)}, fh, indent=1)
            fh.write("\n")
    doc, blob = json.load(open(OUT), object_pairs_hook=_strict_object_pairs_262_2234), open(BIN, "rb").read()
    if a.object:
        def key(rels):
            return [(r["offset"], r["type"], r["addend"], r["symbol"].split("17h")[0].split(".llvm.")[0])
                    for r in rels if "anon." not in r["symbol"]]
        for rec, (sec, body, rels) in zip(doc["records"], select(a.object, t)):
            same = body == blob[rec["source_offset"]:][:rec["rebuilt_bytes"]] and key(rels) == key(rec["relocations"])
            print("object %s: %d B, equals rebuilt.bin and named relocations: %s" % (rec["name"], len(body), same))
            if not same:
                return 1
    drop = ("destination", "bound", "resolution")
    found = [(r["section"], blob[r["source_offset"]:][:r["rebuilt_bytes"]],
              [{k: v for k, v in x.items() if k not in drop} for x in r["relocations"]]) for r in doc["records"]]
    again = {"target_sha256": TARGET_SHA, "records": records(found, t)}
    for r in again["records"]:
        print("%s %#x..%#x: target %d B, rebuilt %d B, raw equal %d, masked %d, differences outside "
              "relocations %d, unmasked equal %s, relocations bound %d/%d" % (
                  r["name"], r["start"], r["end"], r["target_bytes"], r["rebuilt_bytes"], r["raw_equal_bytes"],
                  r["masked_bytes"], len(r["differences_outside_relocations"]), r["unmasked_equal"],
                  r["relocations_bound"], len(r["relocations"])))
        for x in r["relocations"]:
            if not x["bound"]:
                print("  UNBOUND +%#x %s -> %s %s" % (x["offset"], x["symbol"][-50:], x["destination"], x["resolution"]))
        if r["differences_outside_relocations"]:
            print("  differing bytes are only %%rsp disp8 fields: %s (%d instructions)"
                  % (r["differences_are_rsp_disp8_only"], len(r["differing_instructions"])))
            for p in r["differing_instructions"]:
                print("   ", p)
    ok = True
    for what, good in facts(t):
        print("fact %-70s %s" % (what, good))
        ok &= good
    recs = {r["name"]: r for r in again["records"]}
    ok &= recs["ensure_dirs"]["unmasked_equal"] and recs["sleep_retry::<copy_file closure>"]["unmasked_equal"]
    cf = recs["copy_file"]
    ok &= cf["rebuilt_bytes"] == cf["target_bytes"] == 431 and cf["differences_are_rsp_disp8_only"]
    ok &= len(cf["differences_outside_relocations"]) == 27
    print("records.json reproduces:", again == doc)
    ok &= again == doc
    print("RESULT", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
