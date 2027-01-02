"""RE-015 (issue 3909, component storage, inferred): node 115 FDE 0x1563fc0 (342 B), the AwsName-gated directory removal (STATIC_CONFIG consumer).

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
FN_VA, FN_END = 0x1563FC0, 0x1564116
SYM = "7cleanup17h"
STATIC_CONFIG = 0x64F06C0
FORCE_VTABLE, FORCE_LOCATION = 0x6411220, 0x6411248
OTHER_LAZY, OTHER_ONCE = 0x64F01C0, 0x64F01D8
OTHER_VTABLE, OTHER_LOCATION = 0x63FE250, 0x63FE278
AWS_SET_MASK = 0x2000800A1
RETRY = 0x1561530
FORCE_RECORDS = "research/work-items/RE-015-node115-static-config-force-instances/records.json"
EMIT_RELOCS = "-C link-arg=-Wl,--emit-relocs"
LITERAL = b"remove_dir"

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
        for sec in self.elf.iter_sections():
            if sec["sh_type"] == "SHT_RELA":
                for r in sec.iter_relocations():
                    if r["r_info_type"] == 8:
                        self.relative[r["r_offset"]] = r["r_addend"]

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
        for sec in self.elf.iter_sections():
            if sec["sh_type"] == "SHT_RELA":
                for r in sec.iter_relocations():
                    if r["r_info_type"] == 8:
                        self.relative[r["r_offset"]] = r["r_addend"]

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
    tdir = Path(os.environ.get("RE015_GATE_TARGET_DIR", Path(tempfile.gettempdir()) / "re015-name-gated-cleanup-gate-target"))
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
    out = dict(fn=dict(symbol=name, size=n, sha256=sha(code), relocations=relocs, data=data_refs))
    (HERE / "ours.bin").write_bytes(code)
    (HERE / "ours.json").write_text(json.dumps(out, indent=1) + chr(10))
    print("build: fn", name, n, "B sha256", sha(code), "relocations", len(relocs))


def window_at(reg, va: int):
    hits = [w for w in reg if w["start"] == va]
    return dict(id=hits[0]["id"], component=hits[0]["component"]) if hits else None


AWS_SET = ["Ec", "NodeTestnet", "NodeTestnet3", "SoloTestnet", "NvTestnet"]


def aws_mask(code: bytes) -> int:
    i = code.index(bytes([0x48, 0xB9]))
    return struct.unpack("<Q", code[i + 2:i + 10])[0]


def check_operand(node: Elf, data: bytes, meta: dict, reg: list, force_text: str, o: dict) -> dict:
    t, sec = o["target"], node.section_of(o["target"])
    row = dict(field=o["field"], mnem=o["mnem"], node_target=hex(t), section=sec)
    if sec == ".got":
        dest = node.got(t)
        row["got_destination"] = hex(dest)
        if dest == STATIC_CONFIG:
            row["check"] = "STATIC_CONFIG LazyLock cell"
            return row
        w = window_at(reg, dest)
        row["check"] = "registered window %s (%s)" % (w["id"], w["component"]) if w else "GOT destination, not a registered window"
        return row
    if sec == ".rodata":
        ref = bytes.fromhex(meta["fn"]["data"][str(o["field"])])
        require(ref.startswith(LITERAL) and node.read(t, len(LITERAL)) == LITERAL, "rodata at %s is not the harness literal" % hex(t))
        row["check"] = "rodata %d B equal to the harness: %s" % (len(LITERAL), LITERAL.decode())
        return row
    if sec == ".data.rel.ro":
        if t in (FORCE_VTABLE, FORCE_LOCATION):
            require(hex(FORCE_VTABLE) in force_text, "force vtable not in force-instances records")
            row["check"] = "STATIC_CONFIG force vtable/Location listed in RE-015 static-config-force-instances"
        elif t in (OTHER_VTABLE, OTHER_LOCATION):
            slots = [hex(node.relative[t + k]) for k in range(0, 40, 8) if t + k in node.relative]
            row["check"] = "second LazyLock force vtable/Location, RELATIVE slots %s" % slots
        else:
            raise SystemExit("FAIL: unexpected data.rel.ro reference %s" % hex(t))
        return row
    if t in (OTHER_LAZY, OTHER_ONCE):
        row["check"] = "second LazyLock static (%s section, Once at +0x18), local rip-relative" % sec
        return row
    if sec == ".text":
        require(t == RETRY, "unexpected direct call %s" % hex(t))
        w = window_at(reg, t)
        row["check"] = "direct call to the retry helper%s" % ("; registered window %s (%s)" % (w["id"], w["component"]) if w else "")
        return row
    row["check"] = "PLT stub"
    return row


def location(node: Elf, va: int) -> dict:
    n, line, col = struct.unpack("<QII", node.read(va + 8, 16))
    return dict(address=hex(va), file=node.read(node.relative[va], n).decode(), line=line, col=col)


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
    require(aws_mask(code) == aws_mask(ours) == AWS_SET_MASK, "AwsName set mask differs")
    cmp = byte_progress.compare(ours, code, relocs)
    require(cmp["relocation_qualified"], "non-relocation bytes differ: %s" % cmp["non_relocation_difference_offsets"])
    reg = [w for w in byte_progress.load_registry(ROOT)["windows"] if w.get("target") == "node115"]
    force_text = (ROOT / FORCE_RECORDS).read_text()
    rows = [check_operand(node, data, meta, reg, force_text, o) for o in external]
    _c, fdes = fde_extents.eh_frame_records(data, fde_extents.sections(data))
    fields = [r["offset"] for r in relocs]
    twins = [hex(f["start"]) for f in fdes if f["end"] - f["start"] == len(code) and f["start"] != FN_VA
             and masked(node.read(f["start"], len(code)), fields) == masked(ours, fields)]
    return dict(
        target=TARGET_REL, target_sha256=TARGET_SHA256,
        function=dict(start=hex(FN_VA), end=hex(FN_END), size=FN_END - FN_VA, node_sha256=sha(code),
                      ours_symbol=meta["fn"]["symbol"], ours_sha256=sha(ours), relocation_fields=len(relocs),
                      raw_equal_bytes=cmp["raw_equal_bytes"], relocation_qualified=True,
                      internal_branches=len(nops) - len(external)),
        relocations=[dict(offset=r["offset"], width=4, kind=r["kind"], addend=r["addend"], symbol=r["symbol"]) for r in relocs],
        operands=rows,
        masked_equal_twins=twins,
        panic_locations=[location(node, a) for a in (FORCE_LOCATION, OTHER_LOCATION)],
        aws_set_mask=dict(node=hex(aws_mask(code)), ours=hex(aws_mask(ours)), variants=AWS_SET),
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
    for p in rec["panic_locations"]:
        print("location %s %s:%d:%d" % (p["address"], p["file"], p["line"], p["col"]))


if __name__ == "__main__":
    main()
