"""RE-015 (issue 3909, component foundation, inferred): node 115 LimitedDisplay<&T> Debug formatters for three
primitive field types: 0x41ca300 (&bool), 0x41ca580 (&f64), 0x41ca700 (&u64; code-identical to &usize).

Static analysis only: reads artifacts/node/115/hl-node, never executes it.
  verify.py --build   rebuild harness/ (cargo +1.95.0 --offline --locked, v0 symbols, --emit-relocs), write ours.bin / ours.json
  verify.py           recompute records.json from the node and the committed ours.* files
  verify.py --check   recompute and compare with the committed records.json (no compiler needed)
Each credited body is the harness monomorph exactly as the link produced it; the mask is its linker-emitted .rela.text
fields. The inner callee at +26 is checked masked-equal to the harness inner Debug function (callee chain), and the
writer vtable, template and suffix literal are checked equal to the par_filter_map packet formatter 0x41ca780.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

def _strict_object_pairs_269_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
_SPEC = importlib.util.spec_from_file_location("re015_pfm_verify", ROOT / "research/work-items/RE-015-node115-par-filter-map-warning/verify.py")
pfm = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(pfm)
byte_progress = pfm.byte_progress

TARGET_REL = pfm.TARGET_REL
TARGET_SHA256 = pfm.TARGET_SHA256
RUSTFLAGS = "-C link-arg=-Wl,--emit-relocs -C symbol-mangling-version=v0"
CANONICAL = 0x41CA780
FUNCS = (("bool", "Rb", 0x41CA300), ("f64", "Rd", 0x41CA580), ("u64", "Ry", 0x41CA700))
SIZE = 120
INNER_FIELD = 26
LITERALS = (b"true", b"false", b"0x", b"0123456789abcdef", b"0123456789ABCDEF", b"00010203040506070809", b"[...]")


def data_checks(node, code: bytes, va: int, data: dict) -> list:
    """Compare each .rodata operand target with the harness bytes: a known literal, a format template, or an 8-byte constant."""
    out = []
    for o in pfm.operands(code, va):
        if node.section_of(o["target"]) != ".rodata":
            continue
        ref = bytes.fromhex(data[str(o["field"])])
        lit = [x for x in LITERALS if ref.startswith(x)]
        k = pfm.template_len(ref)
        if lit:
            n, how = len(lit[0]), "literal %r" % lit[0].decode()
        elif ref[:1] == bytes([0xC0]) and k > 1:
            n, how = k, "format template %s" % ref[:k].hex()
        else:
            n, how = 8, "constant %s" % ref[:8].hex()
        pfm.require(node.read(o["target"], n) == ref[:n], "rodata at %s differs from the harness (%s)" % (hex(o["target"]), how))
        out.append("+%d %s %s equal" % (o["field"], hex(o["target"]), how))
    return out


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def build() -> None:
    tdir = Path(os.environ.get("RE015_LDP_TARGET_DIR", Path(tempfile.gettempdir()) / "re015-ldp-target"))
    env = dict(os.environ, CARGO_TARGET_DIR=str(tdir), RUSTFLAGS=RUSTFLAGS)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"], cwd=HERE / "harness", env=env, check=True)
    e = pfm.Elf((tdir / "release" / "app").read_bytes())
    st = e.elf.get_section_by_name(".symtab")
    funcs = dict((s.name, (s["st_value"], s["st_size"])) for s in st.iter_symbols() if s["st_info"]["type"] == "STT_FUNC" and s["st_size"])
    sec = e.elf.get_section_by_name(".rela.text")
    symtab = e.elf.get_section(sec["sh_link"])
    rel = [r for r in sec.iter_relocations()]

    def body(name: str) -> dict:
        va, n = funcs[name]
        rs = sorted((dict(offset=r["r_offset"] - va, width=4, kind=r["r_info_type"], addend=r["r_addend"], symbol=symtab.get_symbol(r["r_info_sym"]).name)
                     for r in rel if va <= r["r_offset"] < va + n), key=lambda r: r["offset"])
        code = e.read(va, n)
        data = dict((str(o["field"]), e.read(o["target"], 64).hex()) for o in pfm.operands(code, va) if e.section_of(o["target"]) == ".rodata")
        return dict(symbol=name, size=n, code=code.hex(), relocations=rs, data=data)

    out = dict()
    blob = b""
    for ty, code, _va in FUNCS:
        hits = [k for k in funcs if "LimitedDisplay" + code + "E" in k and k.count("Debug3fmt")]
        pfm.require(len(hits) == 1, "%s monomorph: %d hits" % (ty, len(hits)))
        b = body(hits[0])
        inner = [r["symbol"] for r in b["relocations"] if r["offset"] == INNER_FIELD]
        pfm.require(len(inner) == 1 and inner[0] in funcs, "%s inner callee missing" % ty)
        b["inner"] = body(inner[0])
        b["offset"] = len(blob)
        blob += bytes.fromhex(b["code"])
        out[ty] = b
    (HERE / "ours.bin").write_bytes(blob)
    (HERE / "ours.json").write_text(json.dumps(out, indent=1) + chr(10))
    print("build: %d monomorphs, ours.bin %d B sha256 %s" % (len(out), len(blob), sha(blob)))


def analyze() -> dict:
    data = (ROOT / TARGET_REL).read_bytes()
    pfm.require(sha(data) == TARGET_SHA256, "target sha256 mismatch")
    node = pfm.Elf(data)
    meta = json.loads((HERE / "ours.json").read_text(), object_pairs_hook=_strict_object_pairs_269_0204)
    blob = (HERE / "ours.bin").read_bytes()
    reg = [w for w in byte_progress.load_registry(ROOT)["windows"] if w.get("target") == "node115"]
    canon_ops = dict((o["field"], o["target"]) for o in pfm.operands(node.read(CANONICAL, SIZE), CANONICAL))
    canon_rec = json.loads((ROOT / "research/work-items/RE-015-node115-par-filter-map-warning/records.json").read_text(), object_pairs_hook=_strict_object_pairs_269_0204)["formatter"]
    rows = []
    for ty, _code, va in FUNCS:
        m = meta[ty]
        ours = blob[m["offset"]:m["offset"] + m["size"]]
        pfm.require(ours.hex() == m["code"] and len(ours) == SIZE, "%s body does not match ours.json" % ty)
        pfm.require(pfm.fde_end(data, va) == va + SIZE, "%s FDE extent changed" % ty)
        code = node.read(va, SIZE)
        ops = pfm.operands(code, va)
        pfm.require([o["field"] for o in ops] == [r["offset"] for r in m["relocations"]], "%s relocation fields differ from node operands" % ty)
        cmp = byte_progress.compare(ours, code, m["relocations"])
        pfm.require(cmp["relocation_qualified"], "%s non-relocation bytes differ" % ty)
        same = dict((o["field"], o["target"] == canon_ops.get(o["field"])) for o in ops)
        pfm.require(all(v for f, v in same.items() if f != INNER_FIELD), "%s vtable/template/literal/write differ from 0x41ca780" % ty)
        inner_va = [o["target"] for o in ops if o["field"] == INNER_FIELD][0]
        inner = m["inner"]
        ib = bytes.fromhex(inner["code"])
        ifields = [r["offset"] for r in inner["relocations"]]
        pfm.require(pfm.masked(node.read(inner_va, len(ib)), ifields) == pfm.masked(ib, ifields), "%s inner callee differs from node %s" % (ty, hex(inner_va)))
        pfm.require(pfm.fde_end(data, inner_va) == inner_va + len(ib), "%s inner FDE size differs" % ty)
        iw = pfm.window_at(reg, inner_va)
        dchk = data_checks(node, code, va, m["data"]) + ["inner " + x for x in data_checks(node, node.read(inner_va, len(ib)), inner_va, inner["data"])]
        rows.append(dict(type=ty, start=hex(va), end=hex(va + SIZE), size=SIZE, node_sha256=sha(code), ours_symbol=m["symbol"],
                         ours_offset=m["offset"], ours_sha256=sha(ours), relocation_fields=len(m["relocations"]),
                         raw_equal_bytes=cmp["raw_equal_bytes"], relocation_qualified=True,
                         relocations=[dict((k, r[k]) for k in ("offset", "width", "kind", "addend", "symbol")) for r in m["relocations"]],
                         inner=dict(node=hex(inner_va), size=len(ib), ours_symbol=inner["symbol"], masked_equal_fields=len(ifields),
                                    registered_window=iw["id"] if iw else None),
                         data_checks=dchk,
                         shared_with_0x41ca780=["+%d %s" % (f, hex(canon_ops[f])) for f in sorted(same) if f != INNER_FIELD]))
    pfm.require(canon_rec["start"] == hex(CANONICAL) and canon_rec["relocation_qualified"], "canonical formatter record missing")
    return dict(target=TARGET_REL, target_sha256=TARGET_SHA256, ours_sha256=sha(blob), functions=rows)


def main() -> None:
    if "--build" in sys.argv:
        build()
    rec = analyze()
    text = json.dumps(rec, indent=1) + chr(10)
    if "--check" in sys.argv:
        pfm.require((HERE / "records.json").read_text() == text, "records.json drift")
        print("check: records.json reproduces")
    else:
        (HERE / "records.json").write_text(text)
    for f in rec["functions"]:
        print("%s %s..%s %d B relocation_fields=%d raw_equal_bytes=%d relocation_qualified=%s inner %s %d B masked-equal (%s)" % (
            f["type"], f["start"], f["end"], f["size"], f["relocation_fields"], f["raw_equal_bytes"], f["relocation_qualified"],
            f["inner"]["node"], f["inner"]["size"], f["inner"]["registered_window"]))
        print("   shared with 0x41ca780:", ", ".join(f["shared_with_0x41ca780"]))
        print("   data:", "; ".join(f["data_checks"]))


if __name__ == "__main__":
    main()
