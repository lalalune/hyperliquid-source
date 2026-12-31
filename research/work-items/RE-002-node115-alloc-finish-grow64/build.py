#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Compile RawVecInner::finish_grow for a 64-byte, 8-aligned element and compare it with node 115 at 0x144dd50.

Default mode (no build): recompute the comparison from bodies.bin + records.json against the node.
--rebuild: build harness/ with rustc 1.95.0 ThinLTO (+ -C save-temps), extract the post-LTO bodies and
relocations from the object that holds crate l, and rewrite bodies.bin + records.json.
--ablation FILE: build with FILE as l/src/lib.rs and only print the comparison (negative controls).
"""
import argparse, hashlib, json, os, re, shutil, subprocess, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
NODE_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# (name, start, bytes, symbol pattern in the harness object)
FUNCS = [
    ("finish_grow", 0x144DD50, 134, r"RawVecInner\$LT\$A\$GT\$11finish_grow17h[0-9a-f]{16}E$"),
    ("grow_one", 0x144DCF0, 88, r"RawVec\$LT\$T\$C\$A\$GT\$8grow_one17h[0-9a-f]{16}E$"),
]


def node_bytes(start, n):
    from elftools.elf.elffile import ELFFile
    with open(NODE, "rb") as f:
        e = ELFFile(f)
        for seg in e.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= start < seg["p_vaddr"] + seg["p_filesz"]:
                f.seek(seg["p_offset"] + start - seg["p_vaddr"])
                return f.read(n)
    raise SystemExit("address not in a PT_LOAD segment")


def compare(src, tgt, relocs):
    masked = set()
    for r in relocs:
        masked.update(range(r["offset"], r["offset"] + r["width"]))
    raw = [i for i in range(len(tgt)) if src[i] != tgt[i]]
    nonrel = [i for i in raw if i not in masked]
    return {
        "bytes": len(tgt),
        "raw_equal_bytes": len(tgt) - len(raw),
        "relocation_bytes": len(masked),
        "non_relocation_bytes": len(tgt) - len(masked),
        "equal_non_relocation_bytes": len(tgt) - len(masked) - len(nonrel),
        "raw_equal": not raw,
        "relocation_qualified": not nonrel,
        "raw_difference_offsets": raw,
        "non_relocation_difference_offsets": nonrel,
    }


def norm(sym):
    return re.sub(r"17h[0-9a-f]{16}E", "17h#E", sym)


def extract(obj):
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    out = {}
    with open(obj, "rb") as f:
        e = ELFFile(f)
        secs = list(e.iter_sections())
        syms = list(e.get_section_by_name(".symtab").iter_symbols())
        rel = {s["sh_info"]: s for s in secs if isinstance(s, RelocationSection) and s["sh_info"]}
        for y in syms:
            if y["st_info"]["type"] != "STT_FUNC":
                continue
            for name, start, n, pat in FUNCS:
                if re.search(pat, y.name) and y["st_size"] == n:
                    si = y["st_shndx"]
                    body = secs[si].data()[y["st_value"]:y["st_value"] + n]
                    relocs = []
                    for r in (rel[si].iter_relocations() if si in rel else []):
                        off = r["r_offset"] - y["st_value"]
                        if 0 <= off < n:
                            relocs.append({"offset": off, "kind": r["r_info_type"], "width": 4,
                                           "addend": r["r_addend"], "symbol": norm(syms[r["r_info_sym"]].name)})
                    out[name] = (norm(y.name), body, sorted(relocs, key=lambda r: r["offset"]))
    return out


def build(lib=None):
    tmp = Path(tempfile.mkdtemp(prefix="fg64-"))
    try:
        shutil.copytree(HERE / "harness", tmp / "h")
        if lib:
            shutil.copy(lib, tmp / "h/l/src/lib.rs")
        env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_TARGET_DIR=str(tmp / "t"))
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"]
        print("$ RUSTFLAGS=\"-C save-temps\"", " ".join(cmd), "  (in a copy of harness/)")
        subprocess.run(cmd, cwd=tmp / "h", env=env, check=True)
        deps = tmp / "t/release/deps"
        objs = sorted(p for p in deps.iterdir()
                      if p.name.startswith("b-") and ".l-" in p.name and p.name.endswith(".rcgu.o.rcgu.o"))
        found = {}
        for o in objs:
            for k, v in extract(o).items():
                found.setdefault(k, v)
        print("post-LTO objects of crate l:", len(objs))
        return found
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def report(found):
    rows = []
    for name, start, n, _ in FUNCS:
        if name not in found:
            print("%s: no %d-byte body in the build" % (name, n))
            continue
        sym, body, relocs = found[name]
        c = compare(body, node_bytes(start, n), relocs)
        print("%s %#x %d B: raw_equal_bytes=%d relocation_bytes=%d non_relocation_differences=%s relocation_qualified=%s"
              % (name, start, n, c["raw_equal_bytes"], c["relocation_bytes"], c["non_relocation_difference_offsets"],
                 c["relocation_qualified"]))
        rows.append((name, start, n, sym, body, relocs, c))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--ablation")
    a = ap.parse_args()
    assert hashlib.sha256(NODE.read_bytes()).hexdigest() == NODE_SHA, "wrong node binary"
    if a.ablation:
        print("ablation:", a.ablation)
        report(build(HERE / a.ablation))
        return
    if a.rebuild:
        blob, recs = b"", []
        for name, start, n, sym, body, relocs, c in report(build()):
            recs.append({"function": name, "start": start, "end": start + n, "source_offset": len(blob),
                         "symbol": sym, "source_body_sha256": hashlib.sha256(body).hexdigest(),
                         "target_body_sha256": hashlib.sha256(node_bytes(start, n)).hexdigest(),
                         "relocations": relocs, "comparison": c})
            blob += body
        (HERE / "bodies.bin").write_bytes(blob)
        doc = {"target_sha256": NODE_SHA, "toolchain": "rustc 1.95.0", "records": recs}
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        print("wrote bodies.bin %d B and records.json" % len(blob))
        return
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    blob = (HERE / "bodies.bin").read_bytes()
    for r in doc["records"]:
        n = r["end"] - r["start"]
        body = blob[r["source_offset"]:r["source_offset"] + n]
        assert hashlib.sha256(body).hexdigest() == r["source_body_sha256"], r["function"]
        tgt = node_bytes(r["start"], n)
        assert hashlib.sha256(tgt).hexdigest() == r["target_body_sha256"], r["function"]
        c = compare(body, tgt, r["relocations"])
        assert c == r["comparison"], (r["function"], c)
        print("VERIFIED %s %#x %d B relocation_qualified=%s raw_equal_bytes=%d"
              % (r["function"], r["start"], n, c["relocation_qualified"], c["raw_equal_bytes"]))


if __name__ == "__main__":
    main()
