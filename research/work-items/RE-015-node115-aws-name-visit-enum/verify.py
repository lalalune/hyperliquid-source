"""RE-015 (issue 3909, component constants): node 115 FDEs 0x14be160 (1223 B) and 0x14be630 (2800 B), the two
rmp_serde monomorphisations of the derived global_constants::AwsName Deserialize visit_enum (79 unit variants).

Static analysis only: reads artifacts/node/115/hl-node, never executes it.
  verify.py --build   rebuild harness/ (cargo +1.95.0 --offline --locked, linked with --emit-relocs), write ours.bin and ours.json
  verify.py           recompute records.json from the node and the committed ours.* files
  verify.py --check   recompute and compare with the committed records.json (no compiler needed)
The credited source is ours.bin exactly as the harness link produced it; the mask is the linker-emitted .rela.text
records of each function. No node bytes are written into any source file. Call targets are checked by comparing the
node callee FDE with the harness callee (recorded in ours.json), and jump tables by their decoded in-function targets.
"""
from __future__ import annotations

import difflib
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

def _strict_object_pairs_268_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EMIT_RELOCS = "-C link-arg=-Wl,--emit-relocs"
BIN = "constants_cross_cgu_codecs"
VISIT = "AwsName$GT$..deserialize..__Visitor$u20$as$u20$serde_core..de..Visitor$GT$10visit_enum17h"
FNS = (("str_form", 0x14BE160, 0x14BE627), ("variant_access_form", 0x14BE630, 0x14BF120))
VARIANTS = 79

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






def norm(code: bytes) -> list:
    return [x.mnemonic + " " + ("" if ("rip" in x.op_str or x.mnemonic == "call" or x.mnemonic.startswith("j")) else x.op_str)
            for x in MD.disasm(code, 0)]


def matched(a: list, b: list) -> int:
    return sum(q.size for q in difflib.SequenceMatcher(None, a, b, autojunk=False).get_matching_blocks())


def table_offsets(elf: Elf, table: int, fn_va: int) -> list:
    return [table + struct.unpack("<i", elf.read(table + 4 * i, 4))[0] - fn_va for i in range(VARIANTS)]


def build() -> None:
    tdir = Path(os.environ.get("RE015_VISIT_ENUM_TARGET_DIR", Path(tempfile.gettempdir()) / "re015-aws-visit-enum-target"))
    env = dict(os.environ, CARGO_TARGET_DIR=str(tdir), RUSTFLAGS=EMIT_RELOCS)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"], cwd=HERE / "harness", env=env, check=True)
    e = Elf((tdir / "release" / BIN).read_bytes())
    st = e.elf.get_section_by_name(".symtab")
    funcs = [(s["st_value"], s["st_size"], s.name) for s in st.iter_symbols() if s["st_size"] and s["st_info"]["type"] == "STT_FUNC"]
    by_addr = dict((a, (n, name)) for a, n, name in funcs)
    sec = e.elf.get_section_by_name(".rela.text")
    require(sec is not None, "no .rela.text in the harness link")
    rsym = e.elf.get_section(sec["sh_link"])
    rels = list(sec.iter_relocations())

    def describe(va: int, n: int) -> dict:
        code = e.read(va, n)
        relocs = sorted((dict(offset=r["r_offset"] - va, width=4, kind=r["r_info_type"], addend=r["r_addend"],
                              symbol=rsym.get_symbol(r["r_info_sym"]).name)
                         for r in rels if va <= r["r_offset"] < va + n), key=lambda r: r["offset"])
        callees, tables = dict(), dict()
        for o in operands(code, va):
            if va <= o["target"] < va + n:
                continue
            if o["mnem"] == "call":
                cn, cname = by_addr[o["target"]]
                callees[str(o["field"])] = dict(symbol=cname, size=cn, code=e.read(o["target"], cn).hex())
            elif e.section_of(o["target"]) == ".rodata":
                tables[str(o["field"])] = table_offsets(e, o["target"], va)
        return dict(size=n, sha256=sha(code), relocations=relocs, callees=callees, jump_tables=tables), code

    out, blob = dict(candidates=dict()), b""
    picked = dict()
    for size in (2800, 1223):
        cands = [(a, n, name) for a, n, name in funcs if VISIT in name and n == size]
        out["candidates"][str(size)] = sorted(name for _a, _n, name in cands)
        if size == 2800:
            require(len(cands) == 1, "expected one 2800-byte AwsName visit_enum")
            picked[size] = cands[0]
        else:
            inner = set(c["symbol"] for c in describe(picked[2800][0], 2800)[0]["callees"].values() if "any_inner" in c["symbol"])
            same = [c for c in cands if inner & set(x["symbol"] for x in describe(c[0], c[1])[0]["callees"].values())]
            require(len(same) == 1, "1223-byte visit_enum sharing the any_inner callee: %d" % len(same))
            picked[size] = same[0]
    out["fns"] = []
    for key, va, end in FNS:
        a, n, name = picked[end - va]
        d, code = describe(a, n)
        d.update(key=key, symbol=name, offset=len(blob))
        blob += code
        out["fns"].append(d)
    (HERE / "ours.bin").write_bytes(blob)
    (HERE / "ours.json").write_text(json.dumps(out, indent=1) + chr(10))
    for d in out["fns"]:
        print("build: %s %s %d B sha256 %s relocations %d" % (d["key"], d["symbol"], d["size"], d["sha256"], len(d["relocations"])))


def window_at(reg, va: int):
    hits = [w for w in reg if w["start"] == va]
    return dict(id=hits[0]["id"], component=hits[0]["component"]) if hits else None


# Registry annotations recorded in records.json (SHA-256
# e3d350ae9ed1b3c71e26f5b65b57365887a093a3e462000a1a19b408b6657795).
# They describe the historical catalogue, not target-derived callee semantics.
# Pass the live registry explicitly to audit subsequent registrations.
RECORDED_CALLEE_WINDOWS = (
    dict(start=0x14B3080, id="node115-rmp-anyinner-14b3080", component="foundation"),
)


def analyze(registry=None) -> dict:
    data = (ROOT / TARGET_REL).read_bytes()
    require(sha(data) == TARGET_SHA256, "target sha256 mismatch")
    node = Elf(data)
    _c, fdes = fde_extents.eh_frame_records(data, fde_extents.sections(data))
    fde_by_start = dict((f["start"], f["end"]) for f in fdes)
    meta = json.loads((HERE / "ours.json").read_text(), object_pairs_hook=_strict_object_pairs_268_0134)
    blob = (HERE / "ours.bin").read_bytes()
    reg = RECORDED_CALLEE_WINDOWS if registry is None else [w for w in registry if w.get("target") == "node115"]
    rows, node_any_inner = [], set()
    for (key, va, end), d in zip(FNS, meta["fns"]):
        require(d["key"] == key and fde_by_start.get(va) == end, "FDE extent changed for %s" % key)
        code = node.read(va, end - va)
        ours = blob[d["offset"]:d["offset"] + d["size"]]
        require(len(ours) == len(code) and sha(ours) == d["sha256"], "ours.bin slice does not match ours.json / node size")
        relocs = d["relocations"]
        external = [o for o in operands(code, va) if not va <= o["target"] < end]
        require([r["offset"] for r in relocs] == [o["field"] for o in external], "relocation fields differ from node external operand fields")
        cmp = byte_progress.compare(ours, code, relocs)
        require(cmp["relocation_qualified"], "non-relocation bytes differ: %s" % cmp["non_relocation_difference_offsets"])
        callees = dict()
        for o in external:
            t, sec = o["target"], node.section_of(o["target"])
            if o["mnem"] == "call":
                require(t in fde_by_start, "call target %s is not an FDE start" % hex(t))
                c = d["callees"][str(o["field"])]
                nb, ob = norm(node.read(t, fde_by_start[t] - t)), norm(bytes.fromhex(c["code"]))
                m = matched(ob, nb)
                role = "any_inner" if "any_inner" in c["symbol"] else "unit_variant" if "unit_variant" in c["symbol"] else "other"
                require(role != "other", "unexpected callee %s" % c["symbol"])
                if role == "any_inner":
                    node_any_inner.add(t)
                k = (hex(t), role)
                row = callees.setdefault(k, dict(node_target=hex(t), role=role, calls=0, node_size=fde_by_start[t] - t, ours_size=c["size"],
                                                 instructions_matched=m, node_instructions=len(nb), ours_instructions=len(ob),
                                                 window=window_at(reg, t)))
                row["calls"] += 1
            else:
                require(sec == ".rodata" and o["mnem"] == "lea", "unexpected operand %s %s" % (o["mnem"], hex(t)))
                offs = table_offsets(node, t, va)
                require(offs == d["jump_tables"][str(o["field"])], "jump table at %s differs from the harness" % hex(t))
                require(all(0 <= x < end - va for x in offs), "jump table target outside the function")
                callees[(hex(t), "table")] = dict(node_target=hex(t), role="jump table: %d entries, in-function targets equal to the harness" % VARIANTS,
                                                   distinct_targets=len(set(offs)))
        fields = [r["offset"] for r in relocs]
        twins = [hex(f["start"]) for f in fdes if f["end"] - f["start"] == len(code) and f["start"] != va
                 and masked(node.read(f["start"], len(code)), fields) == masked(ours, fields)]
        rows.append(dict(key=key, start=hex(va), end=hex(end), size=end - va, node_sha256=sha(code), ours_symbol=d["symbol"],
                         ours_sha256=sha(ours), ours_offset=d["offset"], relocation_fields=len(relocs),
                         raw_equal_bytes=cmp["raw_equal_bytes"], relocation_qualified=True,
                         relocations=[dict(offset=r["offset"], width=4, kind=r["kind"], addend=r["addend"], symbol=r["symbol"]) for r in relocs],
                         operands=list(callees.values()), masked_equal_twins=twins))
    require(len(node_any_inner) == 1, "node visit_enums do not share one any_inner callee")
    return dict(target=TARGET_REL, target_sha256=TARGET_SHA256, harness_candidates=meta["candidates"], functions=rows)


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
    for f in rec["functions"]:
        print("fn %s %s..%s %d B relocation_fields=%d raw_equal_bytes=%d relocation_qualified=%s twins=%s" % (
            f["key"], f["start"], f["end"], f["size"], f["relocation_fields"], f["raw_equal_bytes"], f["relocation_qualified"], f["masked_equal_twins"]))
        for o in f["operands"]:
            print("  ", json.dumps(o, sort_keys=True))


if __name__ == "__main__":
    main()
