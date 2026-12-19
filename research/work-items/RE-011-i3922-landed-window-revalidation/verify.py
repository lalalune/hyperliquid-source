"""RE-011 #3922. Independent re-derivation of the evm-rpc byte windows registered on main between
6bc3e49351 (2026-12-18 05:00Z) and 9ec5f3d02e (2026-12-19 05:01Z), from node #115 bytes. MIT.

The check does not use the packets' own verifiers or tools/byte_progress.compare. For every
window row pinned in windows.json (copied from the registry at head_commit) it requires, from the target ELF and the committed compiler bytes:

  1. the target and source body digests recorded in the registry row;
  2. [start, end) is exactly one .eh_frame FDE, and a linear decode from start ends at end;
  3. equality outside the masked fields, where a field is 4 bytes at a recorded offset and the
     only extra masked bytes are the opcode bytes of a named, byte-checked linker relaxation;
  4. every masked field is the rel32/disp32 of a target instruction (rip-relative, or fs: for
     TPOFF32, or the imm32 of a relaxed TLS load);
  5. every PC-relative or GOT destination resolves inside the image: calls and jumps reach an
     FDE start or .plt, GOT loads reach a .got slot with a RELATIVE or import relocation, and data
     references reach an allocated section;
  6. within each window, one linker symbol never resolves to two destinations.

--self-test applies five corruptions and requires each to be rejected.
"""
import argparse
import copy
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402
import capstone  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PC_KINDS = (2, 4)          # R_X86_64_PC32, PLT32
GOT_KINDS = (9, 41, 42)    # GOTPCREL, GOTPCRELX, REX_GOTPCRELX
TLS_KINDS = (22, 23)       # GOTTPOFF (relaxed to LE), TPOFF32


def check(cond, msg):
    if not cond:
        raise ValueError(msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Image:
    def __init__(self):
        self.data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        check(sha(self.data) == SHA, "target digest")
        self.secs = [s for s in sections(self.data) if s["address"]]
        self.by = {s["name"]: s for s in self.secs}
        self.fdes = {f["start"]: f["end"] for f in eh_frame_records(self.data, self.secs)[1]}
        self.dyn = {}
        for name in (".rela.dyn", ".rela.plt"):
            s = self.by.get(name)
            for o in range(s["offset"], s["offset"] + s["size"], 24) if s else ():
                slot, info, addend = struct.unpack_from("<QQq", self.data, o)
                self.dyn[slot] = (info & 0xFFFFFFFF, addend, info >> 32)
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True

    def sec(self, va):
        return next((s for s in self.secs if s["address"] <= va < s["address"] + s["size"]), None)

    def raw(self, va, n):
        s = self.sec(va)
        check(s is not None and va + n <= s["address"] + s["size"], f"{va:#x} outside one section")
        return self.data[va - s["address"] + s["offset"]:va - s["address"] + s["offset"] + n]

    def slot(self, va):
        t, a, _ = self.dyn.get(va, (None, None, None))
        if t == 8:
            return ("va", a)
        if t in (1, 6, 7):
            return ("import", va)
        return ("unresolved", va)


def relocations(row, cache):
    ref = row.get("relocations")
    if not ref:
        return []
    path = ref["path"]
    if path not in cache:
        cache[path] = json.loads((ROOT / path).read_text())
    node = cache[path]
    for key in ref["pointer"]:
        node = node[key]
    return [node] if isinstance(node, dict) else node


# Named relaxations: extra masked bytes before the field and the byte rule they must satisfy.
def relaxation_mask(src, tgt, off, kind, name):
    if name == "gotpcrelx-mov-lea":
        check(kind in (41, 42) and src[off - 2] == 0x8B and tgt[off - 2] == 0x8D, "mov->lea relaxation bytes")
        return {off - 2}
    if name == "gotpcrelx-call":
        check(kind in (41, 42) and src[off - 2:off] == b"\xff\x15" and tgt[off - 2:off] == b"\x67\xe8",
              "call relaxation bytes")
        return {off - 2, off - 1}
    if name == "gottpoff-ie-le":
        # mov r64, [rip+x] (REX.W 8B /r, mod 00 rm 101) -> mov r64, imm32 (REX.W C7 /0 mod 11)
        rex_s, op_s, modrm_s = src[off - 3:off]
        rex_t, op_t, modrm_t = tgt[off - 3:off]
        reg = (modrm_s >> 3) & 7
        check(kind == 22 and op_s == 0x8B and modrm_s & 0xC7 == 0x05 and op_t == 0xC7
              and modrm_t == 0xC0 | reg and rex_t == (rex_s & ~4 | (rex_s >> 2 & 1)), "IE->LE relaxation bytes")
        return {off - 3, off - 2, off - 1}
    raise ValueError("unknown relaxation " + str(name))


# Mangled Rust names and underscore or libc C symbols; descriptive labels ("location", "task table") are skipped.
LINKER_SYMBOL = re.compile(r"^(_ZN|_R|_[A-Za-z0-9_]+$|(memcpy|memmove|memset|memcmp|bcmp|strlen|malloc|free|realloc)$)")


def window(img, row, rels):
    start, end = row["start"], row["end"]
    n = end - start
    tgt = img.raw(start, n)
    check(sha(tgt) == row["target_body_sha256"], f"{start:#x} target digest")
    src_all = (ROOT / row["source"]["path"]).read_bytes()
    if row["source"].get("encoding") == "hex":
        src_all = bytes.fromhex(src_all.decode())
    so = row["source"].get("offset", 0)
    src = src_all[so:so + row["source"].get("length", n)]
    check(len(src) == n and sha(src) == row["source"]["body_sha256"], f"{start:#x} source digest/extent")
    check(img.fdes.get(start) == end, f"{start:#x} is not one FDE [start, end)")
    insns = list(img.md.disasm(tgt, start))
    check(insns and insns[-1].address + insns[-1].size == end, f"{start:#x} linear decode does not end at the FDE end")
    operand = {}
    for i in insns:
        o = i.address - start
        if i.disp_offset and ("rip" in i.op_str or "fs:" in i.op_str) and i.disp_offset + 4 <= i.size:
            operand[o + i.disp_offset] = i
        if i.imm_size == 4 and i.imm_offset:
            operand.setdefault(o + i.imm_offset, i)
    mask, dests, symdest = set(), [], {}
    for r in rels:
        off, kind, add = r["offset"], r.get("kind", r.get("type")), r["addend"]
        check(r.get("width", 4) == 4 and kind in PC_KINDS + GOT_KINDS + TLS_KINDS, f"{start:#x}+{off:#x} field kind")
        field = set(range(off, off + 4))
        if r.get("relaxation"):
            field |= relaxation_mask(src, tgt, off, kind, r["relaxation"])
        check(not field & mask and off + 4 <= n, f"{start:#x}+{off:#x} overlapping field")
        mask |= field
        i = operand.get(off)
        check(i is not None, f"{start:#x}+{off:#x} field is not an instruction rel32/disp32")
        value = struct.unpack_from("<i", tgt, off)[0]
        if kind in TLS_KINDS:
            check("fs:" in i.op_str or (r.get("relaxation") == "gottpoff-ie-le" and i.mnemonic == "mov"),
                  f"{start:#x}+{off:#x} TLS field operand")
            continue
        check("rip" in i.op_str or i.mnemonic.startswith(("call", "j")), f"{start:#x}+{off:#x} not PC-relative")
        dest = start + off + value - add
        if kind in GOT_KINDS and not r.get("relaxation"):
            s = img.sec(dest)
            check(s is not None and s["name"] in (".got", ".got.plt"), f"{start:#x}+{off:#x} GOT field outside .got")
            dest = img.slot(dest)
            check(dest[0] != "unresolved", f"{start:#x}+{off:#x} GOT slot without RELATIVE/import relocation")
        else:
            dest = ("va", dest)
        if dest[0] == "va":
            s = img.sec(dest[1])
            check(s is not None, f"{start:#x}+{off:#x} destination outside the image")
            if i.mnemonic.startswith(("call", "jmp")) and "rip" not in i.op_str or (
                    kind in GOT_KINDS and i.mnemonic == "call"):
                check(dest[1] in img.fdes or s["name"] == ".plt", f"{start:#x}+{off:#x} call not at an FDE start")
        dests.append(dest)
        sym = r.get("symbol")
        if isinstance(sym, str) and LINKER_SYMBOL.match(sym):
            check(symdest.setdefault(sym, dest) == dest, f"{start:#x}: {sym[-60:]} resolves to two destinations")
    diff = {k for k in range(n) if src[k] != tgt[k]}
    check(not diff - mask, f"{start:#x} differs outside masked fields at {sorted(diff - mask)[:4]}")
    check(len(mask) < n, f"{start:#x} fully masked")
    return dict(bytes=n, raw_equal=n - len(diff), fields=len(rels), masked=len(mask), symbols=len(symdest),
                calls_to_fde=sum(1 for d in dests if d[0] == "va" and d[1] in img.fdes),
                imports=sum(1 for d in dests if d[0] == "import"))


def registry_drift(doc):
    """Pinned rows that the live registry no longer carries unchanged (informational, not a failure)."""
    idx = json.loads((ROOT / "research/byte-windows.json").read_text())
    rows = {w["id"]: w for w in idx.get("windows", [])}
    for sh in idx.get("shards", []):
        path = sh if isinstance(sh, str) else sh.get("path")
        for w in json.loads((ROOT / path).read_text())["windows"]:
            rows[w["id"]] = w
    keys = ("start", "end", "target_body_sha256", "component", "evidence", "source", "relocations")
    return [p["id"] for p in doc["windows"]
            if p["id"] not in rows or any(rows[p["id"]].get(k) != p.get(k) for k in keys)]


def run(img, rows, cache):
    results = {}
    for w in rows:
        results[w["id"]] = window(img, w, relocations(w, cache))
    return results


def self_test(img, rows, cache):
    rejected = []
    base = next(w for w in rows if relocations(w, cache) and any(
        isinstance(r.get("symbol"), str) and LINKER_SYMBOL.match(r["symbol"]) for r in relocations(w, cache)))
    rels = relocations(base, cache)
    for name in ("source_byte", "field_shift", "fde_end", "symbol_two_destinations", "missing_field"):
        w, r = copy.deepcopy(base), copy.deepcopy(rels)
        if name == "source_byte":
            masked = {f["offset"] + k for f in r for k in range(-3, 4)}
            at = next(k for k in range(w["end"] - w["start"]) if k not in masked)
            src = bytearray((ROOT / w["source"]["path"]).read_bytes())
            src[w["source"].get("offset", 0) + at] ^= 1
            tmp = ROOT / "work" / "validation-selftest.bin"
            tmp.parent.mkdir(exist_ok=True)
            tmp.write_bytes(bytes(src))
            w["source"] = dict(w["source"], path=str(tmp.relative_to(ROOT)),
                               body_sha256=sha(bytes(src[w["source"].get("offset", 0):][:w["end"] - w["start"]])))
        elif name == "field_shift":
            r[0]["offset"] += 1
        elif name == "fde_end":
            w["end"] -= 1
            w["target_body_sha256"] = sha(img.raw(w["start"], w["end"] - w["start"]))
            w["source"] = dict(w["source"], length=w["end"] - w["start"])
        elif name == "symbol_two_destinations":
            named = [f for f in r if isinstance(f.get("symbol"), str) and LINKER_SYMBOL.match(f["symbol"])
                     and f.get("kind", f.get("type")) not in TLS_KINDS]
            first = named[0]
            other = next(f for f in r if f is not first and f.get("kind", f.get("type")) not in TLS_KINDS
                         and f.get("symbol") != first["symbol"])
            other["symbol"] = first["symbol"]
        elif name == "missing_field":
            r = r[1:]
        try:
            window(img, w, r)
        except ValueError:
            rejected.append(name)
            continue
        raise AssertionError("corruption accepted: " + name)
    (ROOT / "work" / "validation-selftest.bin").unlink(missing_ok=True)
    return base["id"], rejected


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    doc = json.loads((HERE / "windows.json").read_text())
    check(doc["target_sha256"] == SHA, "pinned target")
    img = Image()
    cache = {}
    rows = doc["windows"]
    results = run(img, rows, cache)
    recorded = {p["id"]: p["result"] for p in doc["windows"]}
    check(results == recorded, "re-derived results differ from windows.json")
    tot = lambda k: sum(r[k] for r in results.values())  # noqa: E731
    print(f"PASS: {len(results)}/{len(doc['windows'])} windows, {tot('bytes')} B, {tot('raw_equal')} B raw-equal, "
          f"{tot('fields')} relocation fields on target rel32/disp32 operands, every window exactly one FDE, "
          f"0 differences outside {tot('masked')} masked bytes, {tot('calls_to_fde')} destinations at FDE starts, "
          f"{tot('imports')} GOT imports, 0 symbols with two destinations in a window")
    drift = registry_drift(doc)
    print(f"INFO: {len(rows) - len(drift)}/{len(rows)} pinned rows are unchanged in the live registry"
          + (f"; changed or removed: {', '.join(drift)}" if drift else ""))
    if args.self_test:
        wid, rej = self_test(img, rows, cache)
        print(f"PASS (SELF-TEST): {len(rej)}/5 corruptions of {wid} rejected: {', '.join(rej)}")


if __name__ == "__main__":
    main()
