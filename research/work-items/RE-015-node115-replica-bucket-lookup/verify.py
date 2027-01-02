"""RE-015 (#3909): node #115 FDE 0x154aa00 (483 B), the name-gated replica-bucket lookup, rebuilt in a ThinLTO+jemalloc harness.

Static analysis only: reads artifacts/node/115/hl-node, never executes it.
  verify.py --build   rebuild the harness (cargo +1.95.0 --offline), extract ours.bin and ours.json
  verify.py           recompute records.json and linked.bin from the node and the committed ours.* files
  verify.py --check   recompute and compare with the committed files (no compiler needed)
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import fde_extents

def _strict_object_pairs_270_0238(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FN_VA, FN_END = 0x154AA00, 0x154ABE3
SYM = "14replica_bucket17h"
API_SECRETS = 0x64F0210
SETTINGS_RECORDS = "research/work-items/RE-001-node115-foundation-settings/README.md"
STATIC_CONFIG = 0x64F06C0
VTABLE_ANCHORS = {0x63FDB38: ("research/work-items/RE-015-replica-bucket-presence-115/README.md", (0x154D160, 0x1543F50))}
FORCE_RECORDS = "research/work-items/RE-015-node115-static-config-force-instances/records.json"

MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def require(ok: bool, msg: str) -> None:
    if not ok:
        raise SystemExit("FAIL: " + msg)


class Elf:
    def __init__(self, data: bytes):
        self.data = data
        self.elf = ELFFile(io.BytesIO(data))
        self.secs = [(s.name, s["sh_addr"], s["sh_size"], s["sh_offset"], s["sh_type"]) for s in self.elf.iter_sections()]
        self.relative = dict()
        self.named = dict()
        for sec in self.elf.iter_sections():
            if sec["sh_type"] != "SHT_RELA":
                continue
            symtab = self.elf.get_section(sec["sh_link"]) if sec["sh_link"] else None
            for r in sec.iter_relocations():
                t = r["r_info_type"]
                if t == 8:
                    self.relative[r["r_offset"]] = r["r_addend"]
                elif symtab is not None and r["r_info_sym"]:
                    self.named[r["r_offset"]] = symtab.get_symbol(r["r_info_sym"]).name

    def section_of(self, va: int) -> str:
        for name, addr, size, _off, _t in self.secs:
            if addr and addr <= va < addr + size:
                return name
        return ""

    def read(self, va: int, n: int) -> bytes:
        for name, addr, size, off, typ in self.secs:
            if typ != "SHT_NOBITS" and addr and addr <= va and va + n <= addr + size:
                return self.data[off + va - addr: off + va - addr + n]
        raise KeyError(hex(va))

    def plt_symbol(self, va: int) -> str | None:
        insn = next(MD.disasm(self.read(va, 6), va), None)
        if insn is None or insn.mnemonic != "jmp" or "rip" not in insn.op_str:
            return None
        return self.named.get(insn.address + insn.size + insn.disp)


def operands(code: bytes, va: int) -> list[dict]:
    out = []
    for x in MD.disasm(code, va):
        if x.disp_offset and "rip" in x.op_str:
            out.append(dict(off=x.address - va, field=x.address - va + x.disp_offset, target=x.address + x.size + x.disp, mnem=x.mnemonic))
        elif x.imm_offset and (x.mnemonic == "call" or x.mnemonic.startswith("j")) and x.size >= 5:
            out.append(dict(off=x.address - va, field=x.address - va + x.imm_offset, target=x.operands[0].imm, mnem=x.mnemonic))
    return out


def masked(code: bytes, ops: list[dict]) -> bytes:
    m = bytearray(code)
    for o in ops:
        m[o["field"]:o["field"] + 4] = bytes(4)
    return bytes(m)


def template_len(b: bytes) -> int:
    i = 0
    while i < len(b):
        c = b[i]
        if c == 0:
            return i + 1
        if c == 0xC0:
            i += 1
        else:
            i += 1 + c
    raise ValueError("unterminated template")


def func_symbols(e: Elf) -> list[tuple[int, int, str]]:
    st = e.elf.get_section_by_name(".symtab")
    out = []
    for s in st.iter_symbols():
        if s["st_value"] and s.entry["st_info"]["type"] in ("STT_FUNC", "STT_OBJECT"):
            out.append((s["st_value"], s["st_size"], s.name))
    return sorted(out)


def symbol_at(syms: list[tuple[int, int, str]], va: int) -> tuple[int, int, str] | None:
    best = None
    for a, n, name in syms:
        if a <= va < a + max(n, 1):
            if best is None or a > best[0]:
                best = (a, n, name)
    return best


def describe(e: Elf, va: int, lo: int, hi: int, syms=None) -> dict:
    if lo <= va < hi:
        return dict(region="internal", rel=va - lo)
    sec = e.section_of(va)
    if sec == ".got":
        if va in e.relative:
            tgt = e.relative[va]
            d = dict(region="got", got=va, value=tgt)
            if syms is not None:
                s = symbol_at(syms, tgt)
                d["symbol"] = s[2] if s else None
            return d
        return dict(region="got", got=va, symbol=e.named.get(va))
    if sec in (".plt", ".plt.sec"):
        return dict(region="plt", symbol=e.plt_symbol(va))
    if sec == ".text":
        return dict(region="text", value=va)
    return dict(region="data", section=sec, value=va)


def pointer_slots(e: Elf, va: int, n: int) -> list[dict]:
    out = []
    for k in range(0, n - 7):
        if va + k in e.relative:
            p = e.relative[va + k]
            sec = e.section_of(p)
            d = dict(slot=k, section=sec)
            if sec != ".text":
                d["head_hex"] = e.read(p, 16).hex()
            out.append(d)
    return out


def object_len(e: Elf, va: int) -> int:
    if e.section_of(va) == ".rodata":
        return template_len(e.read(va, 64))
    if va in e.relative:
        line_col = struct.unpack_from("<Q", e.read(va + 16, 8))[0]
        return 24 if line_col else 16
    return 40


def data_bytes(e: Elf, va: int, syms) -> tuple[bytes, list[dict]]:
    n = object_len(e, va)
    raw = bytearray(e.read(va, n))
    ptrs = pointer_slots(e, va, n)
    for p in ptrs:
        raw[p["slot"]:p["slot"] + 8] = bytes(8)
    return bytes(raw), ptrs


EMIT_RELOCS = "-C link-arg=-Wl,--emit-relocs"


def text_relocations(data: bytes, va: int, n: int) -> list[dict]:
    """Linker-emitted .rela.text records (--emit-relocs) whose field lies in [va, va+n)."""
    elf = ELFFile(io.BytesIO(data))
    sec = elf.get_section_by_name(".rela.text")
    require(sec is not None, "harness link has no .rela.text (build without --emit-relocs?)")
    symtab = elf.get_section(sec["sh_link"])
    rows = []
    for r in sec.iter_relocations():
        off = r["r_offset"]
        if va <= off < va + n:
            rows.append(dict(offset=off - va, width=4, kind=r["r_info_type"], addend=r["r_addend"],
                             symbol=symtab.get_symbol(r["r_info_sym"]).name))
    return sorted(rows, key=lambda x: x["offset"])


def build() -> None:
    harness = HERE / "harness"
    tdir = Path(os.environ.get("RE015_BUCKET_TARGET_DIR", Path(tempfile.gettempdir()) / "re015-replica-bucket-target"))
    env = dict(os.environ, CARGO_TARGET_DIR=str(tdir), RUSTFLAGS=EMIT_RELOCS)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"], cwd=harness, env=env, check=True)
    data = (tdir / "release" / "app").read_bytes()
    e = Elf(data)
    syms = func_symbols(e)
    out = dict()
    blobs = dict()
    for key, sym in (("fn", SYM),):
        va, n, name = next(s for s in syms if sym in s[2])
        code = e.read(va, n)
        blobs[key] = code
        ops = operands(code, va)
        for o in ops:
            d = describe(e, o["target"], va, va + n, syms)
            if d["region"] == "text":
                s = symbol_at(syms, d["value"])
                d["symbol"] = s[2]
                d["body_hex"] = e.read(s[0], s[1]).hex()
            elif d["region"] == "data":
                raw, ptrs = data_bytes(e, d["value"], syms)
                d["data_hex"] = raw.hex()
                d["pointers"] = ptrs
            d.pop("value", None)
            d.pop("got", None)
            o.update(d)
            o.pop("target")
        out[key] = dict(symbol=name, size=n, sha256=sha(code), operands=ops)
        if key == "fn":
            out[key]["relocations"] = text_relocations(data, va, n)
    (HERE / "ours.bin").write_bytes(blobs["fn"])
    (HERE / "ours.json").write_text(json.dumps(out, indent=1) + "\n")
    print("build: fn", out["fn"]["symbol"], out["fn"]["size"], "B sha256", out["fn"]["sha256"])


GOT_EXPECT = (
    ("STATIC_CONFIG", None),
    ("API_SECRETS", "api_secrets"),
    ("_rjem_malloc", "_rjem_malloc"),
    ("memcpy", "memcpy"),
    ("raw_vec12handle_error", "raw_vec12handle_error"),
    ("format_inner", "format12format_inner"),
    ("liner_date..Day$u20$as$u20$core..fmt..Display", "foundation day display"),
    ("3impyNtB9_7Display3fmt", "3impyNtB9_7Display3fmt"),
    ("_rjem_sdallocx", "_rjem_sdallocx"),
    ("4Once4call", "4Once4call"),
)
QUOTE = chr(34)
NL = chr(10)


def registry_labels() -> dict[int, str]:
    reg = byte_progress.load_registry(ROOT)
    ws = reg["windows"] if isinstance(reg, dict) else reg
    out = dict()
    for w in ws:
        if w.get("target") != "node115":
            continue
        a = w["start"]
        a = int(a, 16) if isinstance(a, str) else a
        out[a] = w.get("label") or ""
    return out


def fde_end(data: bytes, va: int) -> int:
    secs = fde_extents.sections(data)
    _c, fdes = fde_extents.eh_frame_records(data, secs)
    return next(f["end"] for f in fdes if f["start"] == va)


def check_got(node: Elf, o: dict, nd: dict, labels: dict[int, str]) -> str:
    sym = o.get("symbol") or ""
    for key, want in GOT_EXPECT:
        if key in sym:
            if key == "memcpy":
                imp = node.named.get(nd["got"])
                require(imp == "memcpy", "node GOT %s imports %r, not memcpy" % (hex(nd["got"]), imp))
                return "GOT %s -> dynamic import memcpy" % hex(nd["got"])
            val = node.relative.get(nd["got"])
            require(val is not None, "node GOT %s has no RELATIVE value" % hex(nd["got"]))
            if want == "api_secrets":
                require(val == API_SECRETS, "API_SECRETS GOT does not point at %s" % hex(API_SECRETS))
                require("0x64f0210" in (ROOT / SETTINGS_RECORDS).read_text(), "settings anchor lacks the cell")
                return "GOT %s -> api_secrets LazyLock cell %s (anchor: RE-001 foundation-settings, initializer 0x1568b20)" % (hex(nd["got"]), hex(val))
            if want is None:
                require(val == STATIC_CONFIG, "STATIC_CONFIG GOT does not point at %s" % hex(STATIC_CONFIG))
                return "GOT %s -> STATIC_CONFIG %s (anchor shared with RE-015 freeze-abci-height-path)" % (hex(nd["got"]), hex(val))
            lab = labels.get(val, "")
            require(want in lab, "GOT %s -> %s: registry label %r lacks %r" % (hex(nd["got"]), hex(val), lab, want))
            return "GOT %s -> %s, registered window label contains %r" % (hex(nd["got"]), hex(val), want)
    raise SystemExit("FAIL: no GOT expectation for " + sym)


def check_text(node: Elf, o: dict, nd: dict) -> str:
    va = nd["value"]
    ours = bytes.fromhex(o["body_hex"])
    end = fde_end(node.data, va)
    body = node.read(va, end - va)
    require(len(body) == len(ours), "local helper %s size %d != ours %d" % (hex(va), len(body), len(ours)))
    oo, no = operands(ours, 0), operands(body, va)
    require([x["field"] for x in oo] == [x["field"] for x in no], "helper operand fields differ at " + hex(va))
    require(masked(ours, oo) == masked(body, no), "helper body differs at " + hex(va))
    tails = []
    for x in no:
        d = describe(node, x["target"], va, end)
        tails.append(hex(node.relative.get(d.get("got"), 0)) if d["region"] == "got" else d["region"])
    return "local helper %s (%d B) equal to ours modulo %d rip field(s); tail targets %s" % (hex(va), len(body), len(no), ",".join(tails))


def check_data(node: Elf, o: dict, nd: dict, force_text: str) -> str:
    va = nd["value"]
    ours = bytes.fromhex(o["data_hex"])
    raw = bytearray(node.read(va, len(ours)))
    ptrs = pointer_slots(node, va, len(ours))
    require([p["slot"] for p in ptrs] == [p["slot"] for p in o["pointers"]], "pointer slots differ at " + hex(va))
    for p, q in zip(ptrs, o["pointers"]):
        raw[p["slot"]:p["slot"] + 8] = bytes(8)
        require(p["section"] == q["section"], "pointer section differs at %s+%d" % (hex(va), p["slot"]))
        if "head_hex" in q:
            require(p.get("head_hex") == q["head_hex"], "pointee bytes differ at %s+%d" % (hex(va), p["slot"]))
    require(bytes(raw) == ours, "data bytes differ at " + hex(va))
    what = "%d B equal with %d pointer slot(s) matched" % (len(ours), len(ptrs))
    if nd["section"] != ".rodata" and (not ptrs or ptrs[0]["slot"] != 0):
        if va in VTABLE_ANCHORS:
            doc, fns = VTABLE_ANCHORS[va]
            got = tuple(node.relative.get(va + p["slot"]) for p in ptrs)
            require(got == fns, "vtable %s callbacks %s != anchored %s" % (hex(va), got, fns))
            text = (ROOT / doc).read_text()
            require(all(hex(f) in text for f in fns), "anchor %s lacks the callbacks" % doc)
            what += "; api_secrets LazyLock force vtable, callbacks %s anchored in %s" % (",".join(hex(f) for f in fns), doc)
        else:
            require((QUOTE + hex(va) + QUOTE) in force_text, "vtable %s not in force-instances records" % hex(va))
            what += "; vtable listed in RE-015 static-config-force-instances records"
    return "data %s %s: %s" % (nd["section"], hex(va), what)


def analyze() -> dict:
    data = (ROOT / TARGET_REL).read_bytes()
    require(sha(data) == TARGET_SHA256, "target sha256 mismatch")
    node = Elf(data)
    require(fde_end(data, FN_VA) == FN_END, "FDE extent changed")
    code = node.read(FN_VA, FN_END - FN_VA)
    ours_meta = json.loads((HERE / "ours.json").read_text(), object_pairs_hook=_strict_object_pairs_270_0238)
    ours = (HERE / "ours.bin").read_bytes()
    require(sha(ours) == ours_meta["fn"]["sha256"], "ours.bin does not match ours.json")
    oo, no = ours_meta["fn"]["operands"], operands(code, FN_VA)
    require(len(ours) == len(code), "size %d != node %d" % (len(ours), len(code)))
    require([x["field"] for x in oo] == [x["field"] for x in no], "operand field offsets differ")
    require(masked(ours, oo) == masked(code, no), "masked bytes differ")
    labels = registry_labels()
    force_text = (ROOT / FORCE_RECORDS).read_text()
    rows = []
    for o, n in zip(oo, no):
        nd = describe(node, n["target"], FN_VA, FN_END)
        require(nd["region"] == o["region"], "operand +%d region %s != ours %s" % (o["off"], nd["region"], o["region"]))
        if nd["region"] == "internal":
            require(nd["rel"] == o["rel"], "internal branch +%d differs" % o["off"])
            how = "internal branch to +%d" % nd["rel"]
        elif nd["region"] == "got":
            how = check_got(node, o, nd, labels)
        elif nd["region"] == "text":
            how = check_text(node, o, nd)
        elif nd["region"] == "data":
            how = check_data(node, o, nd, force_text)
        else:
            sym = node.plt_symbol(n["target"])
            require(sym == o["symbol"], "PLT symbol %r != ours %r" % (sym, o["symbol"]))
            how = "PLT %s -> %s" % (hex(n["target"]), sym)
        rows.append(dict(off=o["off"], field=o["field"], mnem=o["mnem"], region=o["region"], ours_symbol=o.get("symbol"), node_target=hex(n["target"]), check=how))
    relocs = [dict(offset=r["offset"], width=r["width"], kind=r["kind"], addend=r["addend"], symbol=r["symbol"])
              for r in ours_meta["fn"]["relocations"]]
    external = sorted(o["field"] for o in oo if o["region"] != "internal")
    require([r["offset"] for r in relocs] == external,
            "harness .rela.text fields %s != external operand fields %s" % ([r["offset"] for r in relocs], external))
    cmp = byte_progress.compare(ours, code, relocs)
    require(cmp["relocation_qualified"], "non-relocation bytes differ: %s" % cmp["non_relocation_difference_offsets"])
    rec = dict(
        target=TARGET_REL, target_sha256=TARGET_SHA256,
        function=dict(start=hex(FN_VA), end=hex(FN_END), size=FN_END - FN_VA, node_sha256=sha(code),
                      ours_symbol=ours_meta["fn"]["symbol"], ours_sha256=sha(ours), masked_equal=True,
                      operands=len(rows), relocation_fields=len(relocs), raw_equal_bytes=cmp["raw_equal_bytes"],
                      relocation_qualified=True),
        relocations=relocs,
        operands=rows,
    )
    return rec


def main() -> None:
    if "--build" in sys.argv:
        build()
    rec = analyze()
    text = json.dumps(rec, indent=1) + NL
    if "--check" in sys.argv:
        require((HERE / "records.json").read_text() == text, "records.json drift")
        print("check: records.json reproduces")
    else:
        (HERE / "records.json").write_text(text)
    f = rec["function"]
    print("fn %s..%s %d B masked_equal=%s operands=%d relocation_fields=%d raw_equal_bytes=%d relocation_qualified=%s" % (f["start"], f["end"], f["size"], f["masked_equal"], f["operands"], f["relocation_fields"], f["raw_equal_bytes"], f["relocation_qualified"]))
    for r in rec["operands"]:
        print("  +%d %s %s: %s" % (r["off"], r["mnem"], r["region"], r["check"]))

if __name__ == "__main__":
    main()
