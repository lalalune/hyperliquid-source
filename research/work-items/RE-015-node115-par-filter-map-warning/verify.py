"""RE-015 (issue 3909, component foundation, inferred): node 115 FDE 0x46dc2d0 (383 B), the large par_filter_map
result warning: formats a bounded diagnostic when res_len > 20000, then evaluates the STATIC_CONFIG.aws_name log gate
(two AwsName sets, then a crate-private AtomicBool) and drops the message.

Static analysis only: reads artifacts/node/115/hl-node, never executes it.
  verify.py --build   rebuild harness/ (cargo +1.95.0 --offline --locked, linked with --emit-relocs), write ours.bin and ours.json
  verify.py           recompute records.json from the node and the committed ours.* files
  verify.py --check   recompute and compare with the committed records.json (no compiler needed)
The credited source is ours.bin exactly as the harness link produced it; the mask is the linker-emitted .rela.text
records of that function. No node bytes are written into any source file.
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

def _strict_object_pairs_269_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FN_VA, FN_END = 0x46DC2D0, 0x46DC44F
SYM = "3pfm24check_par_filter_map_res17h"
STATIC_CONFIG = 0x64F06C0
FMT_VA, FMT_END = 0x41CA780, 0x41CA7F8
FMT_SYM = "LimitedDisplay$LT$T$GT$$u20$as$u20$core..fmt..Debug$GT$3fmt"
FORCE_RECORDS = "research/work-items/RE-015-node115-static-config-force-instances/records.json"
EMIT_RELOCS = "-C link-arg=-Wl,--emit-relocs"
DATA_REL_RO = {
    0x6411220: ("STATIC_CONFIG force vtable", False),
    0x6411248: ("force Location", True),
}
LITERALS = (b"large par_filter_map res",)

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
        self.globdat = dict()
        for sec in self.elf.iter_sections():
            if sec["sh_type"] == "SHT_RELA":
                syms = self.elf.get_section(sec["sh_link"]) if sec["sh_link"] else None
                for r in sec.iter_relocations():
                    if r["r_info_type"] == 8:
                        self.relative[r["r_offset"]] = r["r_addend"]
                    elif r["r_info_type"] == 6 and syms is not None:
                        self.globdat[r["r_offset"]] = syms.get_symbol(r["r_info_sym"]).name

    def section_of(self, va: int) -> str:
        for name, addr, size, _off, _t in self.secs:
            if addr and addr <= va < addr + size:
                return name
        return ""

    def read(self, va: int, n: int) -> bytes:
        for _name, addr, size, off, typ in self.secs:
            if typ != "SHT_NOBITS" and addr and addr <= va and va + n <= addr + size:
                return self.data[off + va - addr: off + va - addr + n]
        raise KeyError(hex(va))

    def got(self, slot: int) -> int:
        if slot in self.relative:
            return self.relative[slot]
        return struct.unpack("<Q", self.read(slot, 8))[0]

    def symbol(self, needle: str) -> tuple[int, int, str]:
        st = self.elf.get_section_by_name(".symtab")
        hits = [(s["st_value"], s["st_size"], s.name) for s in st.iter_symbols() if needle in s.name and s["st_size"]]
        require(len(hits) == 1, "symbol %s: %d hits" % (needle, len(hits)))
        return hits[0]


MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def operands(code: bytes, va: int) -> list[dict]:
    out = []
    for x in MD.disasm(code, va):
        if x.disp_offset and "rip" in x.op_str:
            out.append(dict(field=x.address - va + x.disp_offset, target=x.address + x.size + x.disp, mnem=x.mnemonic))
        elif x.imm_offset and (x.mnemonic == "call" or x.mnemonic.startswith("j")) and x.size >= 5:
            out.append(dict(field=x.address - va + x.imm_offset, target=x.operands[0].imm, mnem=x.mnemonic))
    return out


def fde_end(data: bytes, va: int) -> int:
    _c, fdes = fde_extents.eh_frame_records(data, fde_extents.sections(data))
    return next(f["end"] for f in fdes if f["start"] == va)


def masked(code: bytes, fields) -> bytes:
    m = bytearray(code)
    for f in fields:
        m[f:f + 4] = bytes(4)
    return bytes(m)




def template_len(b: bytes) -> int:
    i = 0
    while i < len(b):
        c = b[i]
        if c == 0:
            return i + 1
        if c == 0xC0:
            i += 1
        elif c < 0x80:
            i += 1 + c
        else:
            return 0
    return 0


def build() -> None:
    tdir = Path(os.environ.get("RE015_PFM_TARGET_DIR", Path(tempfile.gettempdir()) / "re015-par-filter-map-target"))
    env = dict(os.environ, CARGO_TARGET_DIR=str(tdir), RUSTFLAGS=EMIT_RELOCS)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"], cwd=HERE / "harness", env=env, check=True)
    data = (tdir / "release" / "app").read_bytes()
    e = Elf(data)
    va, n, name = e.symbol(SYM)
    code = e.read(va, n)
    sec = e.elf.get_section_by_name(".rela.text")
    require(sec is not None, "no .rela.text in the harness link")
    symtab = e.elf.get_section(sec["sh_link"])
    relocs = sorted((dict(offset=r["r_offset"] - va, width=4, kind=r["r_info_type"], addend=r["r_addend"],
                          symbol=symtab.get_symbol(r["r_info_sym"]).name)
                     for r in sec.iter_relocations() if va <= r["r_offset"] < va + n), key=lambda r: r["offset"])
    ops = dict((o["field"], o["target"]) for o in operands(code, va))
    data_refs = dict((str(f), e.read(t, 64).hex()) for f, t in sorted(ops.items()) if e.section_of(t) == ".rodata")
    out = dict(fn=dict(symbol=name, size=n, sha256=sha(code), relocations=relocs, data=data_refs),
               callees=harness_callees(e, symtab, relocs, 2))
    (HERE / "ours.bin").write_bytes(code)
    fmt = [k for k in out["callees"] if FMT_SYM in k]
    require(len(fmt) == 1, "formatter symbol: %d hits" % len(fmt))
    (HERE / "formatter.bin").write_bytes(bytes.fromhex(out["callees"][fmt[0]]["code"]))
    (HERE / "ours.json").write_text(json.dumps(out, indent=1) + chr(10))
    print("build: fn", name, n, "B sha256", sha(code), "relocations", len(relocs))


def harness_callees(e: Elf, symtab, relocs: list, depth: int) -> dict:
    """Bodies of the harness pfm-crate text functions named by relocations, followed `depth` levels (for callee-chain checks)."""
    st = e.elf.get_section_by_name(".symtab")
    funcs = dict((s.name, (s["st_value"], s["st_size"])) for s in st.iter_symbols()
                 if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] and s["st_value"])
    sec = e.elf.get_section_by_name(".rela.text")
    out = dict()
    todo = [(r["symbol"], depth) for r in relocs if "pfm.." in r["symbol"]]
    while todo:
        sym, d = todo.pop(0)
        if d == 0 or sym in out or sym not in funcs or funcs[sym][1] > 512:
            continue
        va, n = funcs[sym]
        sub = sorted((dict(offset=r["r_offset"] - va, width=4, kind=r["r_info_type"], addend=r["r_addend"], symbol=symtab.get_symbol(r["r_info_sym"]).name)
                      for r in sec.iter_relocations() if va <= r["r_offset"] < va + n), key=lambda r: r["offset"])
        body = e.read(va, n)
        data = dict((str(o["field"]), e.read(o["target"], 64).hex()) for o in operands(body, va) if e.section_of(o["target"]) == ".rodata")
        out[sym] = dict(size=n, code=body.hex(), relocations=sub, data=data)
        todo += [(x["symbol"], d - 1) for x in sub]
    return out


def callee_chain(node: Elf, callees: dict, sym: str, va: int) -> str:
    """Masked-compare the harness callee `sym` with the node body at `va`, then follow its text calls one level."""
    c = callees[sym]
    ours = bytes.fromhex(c["code"])
    fields = [r["offset"] for r in c["relocations"]]
    require(masked(node.read(va, len(ours)), fields) == masked(ours, fields), "callee %s differs from node %s" % (sym, hex(va)))
    nested = []
    for o in operands(node.read(va, len(ours)), va):
        hits = [r["symbol"] for r in c["relocations"] if r["offset"] == o["field"]]
        if hits and hits[0] in callees and node.section_of(o["target"]) == ".text":
            k = callees[hits[0]]
            kb = bytes.fromhex(k["code"])
            kf = [r["offset"] for r in k["relocations"]]
            require(masked(node.read(o["target"], len(kb)), kf) == masked(kb, kf), "nested callee %s differs from node %s" % (hits[0], hex(o["target"])))
            nested.append("%s %d B masked-equal at %s" % (hits[0], len(kb), hex(o["target"])))
    return "harness callee %s %d B masked-equal over %d fields%s" % (sym, len(ours), len(fields), ("; calls " + "; ".join(nested)) if nested else "")


def window_at(reg, va: int):
    hits = [w for w in reg if w["start"] == va]
    return dict(id=hits[0]["id"], component=hits[0]["component"]) if hits else None


def location(node: Elf, va: int) -> dict:
    n, line, col = struct.unpack("<QII", node.read(va + 8, 16))
    return dict(address=hex(va), file=node.read(node.relative[va], n).decode(), line=line, col=col)


def check_rodata(node: Elf, meta: dict, o: dict) -> str:
    t = o["target"]
    ref = bytes.fromhex(meta["fn"]["data"][str(o["field"])])
    for lit in LITERALS:
        if ref.startswith(lit):
            require(node.read(t, len(lit)) == lit, "node literal at %s differs" % hex(t))
            return "rodata literal %r equal to the harness" % lit.decode()
    k = template_len(ref)
    require(k > 1, "harness rodata at field %d is neither a literal nor a format template" % o["field"])
    require(node.read(t, k) == ref[:k], "node template at %s differs from the harness" % hex(t))
    return "rodata format template %d B equal to the harness: %s" % (k, ref[:k].hex())


def check_operand(node: Elf, meta: dict, reg: list, force_text: str, o: dict) -> dict:
    t, sec = o["target"], node.section_of(o["target"])
    row = dict(field=o["field"], mnem=o["mnem"], node_target=hex(t), section=sec)
    if sec == ".got":
        dest = node.got(t)
        row["got_destination"] = hex(dest)
        if dest == STATIC_CONFIG:
            row["check"] = "STATIC_CONFIG LazyLock cell"
            return row
        if t in node.globdat:
            row["got_destination"] = node.globdat[t]
            row["check"] = "GLOB_DAT import %s" % node.globdat[t]
            return row
        w = window_at(reg, dest)
        row["check"] = "registered window %s (%s)" % (w["id"], w["component"]) if w else "GOT destination, not a registered window"
        return row
    if sec == ".rodata":
        row["check"] = check_rodata(node, meta, o)
        return row
    if sec == ".bss":
        ours = [r for r in meta["fn"]["relocations"] if r["offset"] == o["field"]]
        require(len(ours) == 1 and "FLAG" in ours[0]["symbol"], "bss operand at +%d is not the harness FLAG" % o["field"])
        row["check"] = "crate-private AtomicBool in .bss, harness symbol %s" % ours[0]["symbol"]
        return row
    if sec == ".data.rel.ro":
        require(t in DATA_REL_RO, "unexpected data.rel.ro reference %s" % hex(t))
        role, is_loc = DATA_REL_RO[t]
        if is_loc:
            loc = location(node, t)
            row["check"] = "%s %s:%d:%d" % (role, loc["file"], loc["line"], loc["col"])
        else:
            require(hex(t) in force_text, "force vtable %s not in force-instances records" % hex(t))
            row["check"] = role + ", listed in RE-015 static-config-force-instances"
        return row
    w = window_at(reg, t)
    row["check"] = "code address%s" % ("; registered window %s (%s)" % (w["id"], w["component"]) if w else ", not a registered window")
    sym = [r["symbol"] for r in meta["fn"]["relocations"] if r["offset"] == o["field"]]
    if sec == ".text" and sym and sym[0] in meta.get("callees", {}):
        row["callee_chain"] = callee_chain(node, meta["callees"], sym[0], t)
    return row


def analyze() -> dict:
    data = (ROOT / TARGET_REL).read_bytes()
    require(sha(data) == TARGET_SHA256, "target sha256 mismatch")
    node = Elf(data)
    require(fde_end(data, FN_VA) == FN_END, "FDE extent changed")
    code = node.read(FN_VA, FN_END - FN_VA)
    meta = json.loads((HERE / "ours.json").read_text(), object_pairs_hook=_strict_object_pairs_269_0204)
    ours = (HERE / "ours.bin").read_bytes()
    require(sha(ours) == meta["fn"]["sha256"] and len(ours) == len(code), "ours.bin does not match ours.json or node size")
    relocs = meta["fn"]["relocations"]
    nops = operands(code, FN_VA)
    external = [o for o in nops if not FN_VA <= o["target"] < FN_END]
    require([r["offset"] for r in relocs] == [o["field"] for o in external], "relocation fields differ from node external operand fields")
    cmp = byte_progress.compare(ours, code, relocs)
    require(cmp["relocation_qualified"], "non-relocation bytes differ: %s" % cmp["non_relocation_difference_offsets"])
    reg = [w for w in byte_progress.load_registry(ROOT)["windows"] if w.get("target") == "node115"]
    force_text = (ROOT / FORCE_RECORDS).read_text()
    rows = [check_operand(node, meta, reg, force_text, o) for o in external]
    _c, fdes = fde_extents.eh_frame_records(data, fde_extents.sections(data))
    fields = [r["offset"] for r in relocs]
    twins = [hex(f["start"]) for f in fdes if f["end"] - f["start"] == len(code) and f["start"] != FN_VA
             and masked(node.read(f["start"], len(code)), fields) == masked(ours, fields)]
    fmt_sym = [k for k in meta["callees"] if FMT_SYM in k]
    require(len(fmt_sym) == 1, "formatter symbol missing from ours.json")
    fb = (HERE / "formatter.bin").read_bytes()
    fmeta = meta["callees"][fmt_sym[0]]
    require(fb.hex() == fmeta["code"], "formatter.bin does not match ours.json")
    require(fde_end(data, FMT_VA) == FMT_END and len(fb) == FMT_END - FMT_VA, "formatter FDE extent changed")
    fnode = node.read(FMT_VA, len(fb))
    frel = fmeta["relocations"]
    fcmp = byte_progress.compare(fb, fnode, frel)
    require(fcmp["relocation_qualified"], "formatter non-relocation bytes differ")
    require([x["field"] for x in operands(fnode, FMT_VA)] == [x["offset"] for x in fmeta["relocations"]], "formatter fields differ")
    ffields = [x["offset"] for x in fmeta["relocations"]]
    ftwins = [hex(f["start"]) for f in fdes if f["end"] - f["start"] == len(fb) and f["start"] != FMT_VA
              and masked(node.read(f["start"], len(fb)), ffields) == masked(fb, ffields)]
    frow = [r for r in rows if r["node_target"] == hex(FMT_VA)]
    require(len(frow) == 1 and "callee_chain" in frow[0], "formatter callee chain not checked")
    frod = []
    for o in operands(fnode, FMT_VA):
        sec = node.section_of(o["target"])
        if sec == ".rodata":
            ref = bytes.fromhex(fmeta["data"][str(o["field"])])
            k = template_len(ref)
            if ref.startswith(b"[...]"):
                require(node.read(o["target"], 5) == b"[...]", "formatter suffix literal differs")
                frod.append("+%d %s literal [...] equal to the harness" % (o["field"], hex(o["target"])))
            else:
                require(k > 1 and node.read(o["target"], k) == ref[:k], "formatter template differs at %s" % hex(o["target"]))
                frod.append("+%d %s format template %d B equal to the harness: %s" % (o["field"], hex(o["target"]), k, ref[:k].hex()))
        elif sec == ".data.rel.ro":
            slots = [node.relative.get(o["target"] + 8 * i) for i in range(6)]
            names = ["drop", "size", "align", "write_str", "write_char", "write_fmt"]
            regd = [(nm, hex(x) if x else None, (window_at(reg, x) or dict()).get("id")) for nm, x in zip(names, slots)]
            frod.append("+%d %s writer vtable (observation): %s" % (o["field"], hex(o["target"]),
                        ", ".join("%s=%s%s" % (nm, x, " [%s]" % w if w else "") for nm, x, w in regd)))
    formatter = dict(start=hex(FMT_VA), end=hex(FMT_END), size=len(fb), node_sha256=sha(fnode), ours_symbol=fmt_sym[0],
                     ours_sha256=sha(fb), relocation_fields=len(frel), raw_equal_bytes=fcmp["raw_equal_bytes"],
                     relocation_qualified=True, relocations=fmeta["relocations"], callee_chain=frow[0]["callee_chain"],
                     data_checks=frod, masked_equal_siblings_not_credited=ftwins)
    return dict(
        target=TARGET_REL, target_sha256=TARGET_SHA256,
        function=dict(start=hex(FN_VA), end=hex(FN_END), size=FN_END - FN_VA, node_sha256=sha(code),
                      ours_symbol=meta["fn"]["symbol"], ours_sha256=sha(ours), relocation_fields=len(relocs),
                      raw_equal_bytes=cmp["raw_equal_bytes"], relocation_qualified=True,
                      internal_branches=len(nops) - len(external)),
        relocations=[dict(offset=r["offset"], width=4, kind=r["kind"], addend=r["addend"], symbol=r["symbol"]) for r in relocs],
        operands=rows,
        masked_equal_twins=twins,
        formatter=formatter,
    )


def main() -> None:
    if "--build" in sys.argv:
        build()
    rec = analyze()
    text = json.dumps(rec, indent=1) + chr(10)
    if "--check" in sys.argv:
        require((HERE / "records.json").read_text() == text, "records.json drift")
        print("check: records.json reproduces")
    else:
        (HERE / "records.json").write_text(text)
    f = rec["function"]
    print("fn %s..%s %d B relocation_fields=%d raw_equal_bytes=%d relocation_qualified=%s internal_branches=%d" % (
        f["start"], f["end"], f["size"], f["relocation_fields"], f["raw_equal_bytes"], f["relocation_qualified"], f["internal_branches"]))
    for r in rec["operands"]:
        print("  +%d %s %s -> %s: %s" % (r["field"], r["mnem"], r["section"], r.get("got_destination", r["node_target"]), r["check"]))
    print("masked-equal twins:", rec["masked_equal_twins"])
    g = rec["formatter"]
    print("formatter %s..%s %d B relocation_fields=%d raw_equal_bytes=%d relocation_qualified=%s" % (
        g["start"], g["end"], g["size"], g["relocation_fields"], g["raw_equal_bytes"], g["relocation_qualified"]))
    print("  chain:", g["callee_chain"])
    for x in g["data_checks"]:
        print("  data:", x)
    print("  masked-equal siblings (other inner callees, not credited):", len(g["masked_equal_siblings_not_credited"]))
    for r in rec["operands"]:
        if "callee_chain" in r:
            print("  +%d %s: %s" % (r["field"], r["node_target"], r["callee_chain"]))


if __name__ == "__main__":
    main()
