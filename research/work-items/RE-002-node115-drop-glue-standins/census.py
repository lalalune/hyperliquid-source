"""Drop glue of Vec<T> in node 115 rebuilt from layout stand-ins (MIT).

  python3 census.py                     verify census.json and bodies.bin against the target
  python3 census.py --generate DIR      read the stand-in bodies from DIR/release/deps/dgs-*.rcgu.o (after a
                                        RUSTFLAGS="-C save-temps" build of harness/) and write census.json, bodies.bin
Also the adapter for tools/register_census_delta.py. PLAN maps each stand-in type to the node 115 functions
it is compared with; each was a partial same-extent candidate before.
"""
import argparse, glob, hashlib, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

WINDOW_PREFIX = "node115-dgs-"
TARGET = ROOT / "artifacts/node/115/hl-node"
PLAN = {"T136o88": ["0x22ff310", "0x242bee0", "0x2dde170"], "T128o80": ["0x22fa480"],
        "T40n8": ["0x22fef90", "0x242b9e0", "0x2777c60", "0x2dddcd0"], "T128w24o40": ["0x36cfb00", "0x38ec9a0"],
        "T48nn": ["0x21d82e0", "0x26ad6f0"], "T48vn": ["0x2306ea0", "0x2433550", "0x277d7d0", "0x2def1c0"],
        "T72vn40": ["0x23051e0", "0x2431a80", "0x277b800", "0x2deab40"]}
# stand-in: (size of T, offset of the buffer capacity, element size of the buffer, capacity carries a None niche)
LAYOUT = {"T136o88": (136, 0x58, 1, False), "T128o80": (128, 0x50, 1, False),
          "T40n8": (40, 0x8, 24, True), "T128w24o40": (128, 0x28, 24, False)}
# stand-ins that own two byte buffers: (size of T, owned fields)
TWO = {"T48nn": (48, "Option<Vec<u8>> at +0x0 and +0x18"), "T48vn": (48, "Vec<u8> at +0x0, Option<Vec<u8>> at +0x18"),
       "T72vn40": (72, "Vec<u8> at +0x0, Option<Vec<u8>> at +0x28")}


def describe(name, s):
    if name in TWO:
        size, fields = TWO[name]
        return (f"core::ptr::drop_in_place::<Vec<T>>, T of {size} bytes whose only owned fields are two byte buffers "
                f"({fields}); layout stand-in, concrete type not established ({s})")
    size, cap, elem, niche = LAYOUT[name]
    if elem == 1:
        return (f"core::ptr::drop_in_place::<Vec<T>>, T of {size} bytes whose only owned field is one byte buffer "
                f"(cap +{cap:#x}, ptr +{cap + 8:#x}); layout stand-in, concrete type not established ({s})")
    buf = "one Option<Vec<E>> (None niche in cap)" if niche else "one Vec<E>"
    return (f"core::ptr::drop_in_place::<Vec<T>>, T of {size} bytes whose only owned field is {buf} with {elem}-byte E "
            f"needing no drop (cap +{cap:#x}, ptr +{cap + 8:#x}); layout stand-in, concrete type not established ({s})")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def target_bytes(va, n):
    from elftools.elf.elffile import ELFFile
    with TARGET.open("rb") as f:
        for seg in ELFFile(f).iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= va < seg["p_vaddr"] + seg["p_filesz"]:
                f.seek(seg["p_offset"] + va - seg["p_vaddr"])
                return f.read(n)
    raise ValueError(hex(va))


def extract(objdir):
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    out = {}
    for o in sorted(glob.glob(str(objdir) + "/release/deps/dgs-*.rcgu.o")):
        e = ELFFile(open(o, "rb"))
        for sym in e.get_section_by_name(".symtab").iter_symbols():
            for name in PLAN:
                if "drop_in_place$LT$alloc..vec..Vec$LT$dgs.." + name + "$GT$" in sym.name and sym["st_size"]:
                    a, n, ix = sym["st_value"], sym["st_size"], sym["st_shndx"]
                    rel = []
                    for rs in e.iter_sections():
                        if isinstance(rs, RelocationSection) and rs["sh_info"] == ix:
                            rel += [dict(offset=r["r_offset"] - a, width=4, kind=r["r_info_type"], addend=r["r_addend"])
                                    for r in rs.iter_relocations() if a <= r["r_offset"] < a + n]
                    out[name] = (sym.name, e.get_section(ix).data()[a:a + n], sorted(rel, key=lambda r: r["offset"]))
    return out


def generate(objdir):
    found, records, blob = extract(objdir), [], b""
    for name, starts in PLAN.items():
        symbol, body, rel = found[name]
        offset, blob = len(blob), blob + body
        for s in starts:
            va = int(s, 16)
            tgt = target_bytes(va, len(body))
            cmp = byte_progress.compare(body, tgt, rel)
            records.append(dict(
                id=WINDOW_PREFIX + s[2:], start=va, end=va + len(body), bytes=len(body), stand_in=name,
                label=describe(name, s),
                source_symbol=symbol, source_offset=offset, source_body_sha256=sha(body),
                target_body_sha256=sha(tgt), relocation_qualified=cmp["relocation_qualified"],
                raw_equal=body == tgt, relocations=rel))
    doc = dict(schema_version=1, issue=11389, target_sha256=sha(TARGET.read_bytes()), records=records)
    (HERE / "bodies.bin").write_bytes(blob)
    (HERE / "census.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")


def verify():
    doc, blob = json.loads((HERE / "census.json").read_text(encoding="utf-8")), (HERE / "bodies.bin").read_bytes()
    ok = 0
    for r in doc["records"]:
        body = blob[r["source_offset"]:r["source_offset"] + r["bytes"]]
        tgt = target_bytes(r["start"], r["bytes"])
        assert sha(body) == r["source_body_sha256"] and sha(tgt) == r["target_body_sha256"], r["id"]
        assert byte_progress.compare(body, tgt, r["relocations"])["relocation_qualified"], r["id"]
        bad = bytearray(body)
        bad[0x1c] ^= 1
        assert not byte_progress.compare(bytes(bad), tgt, r["relocations"])["relocation_qualified"], r["id"]
        ok += 1
        print(f"{r['start']:#x} {r['bytes']:4} B {r['stand_in']:10} relocation-qualified, raw-equal {r['raw_equal']}, "
              f"{len(r['relocations'])} relocation fields; flipped buffer-offset byte rejected")
    print(f"{ok} windows, {sum(r['bytes'] for r in doc['records'])} bytes, all relocation-qualified")
    return ok


def build_delta(records, bodies_sha, census_sha):
    rel = HERE.relative_to(ROOT).as_posix()
    windows = []
    for i, r in enumerate(records):
        windows.append(dict(
            id=r["id"], label=r["label"], component="foundation", dependency="rust-core", target="node115",
            start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=rel + "/bodies.bin", encoding="binary", offset=r["source_offset"], length=r["bytes"],
                        body_sha256=r["source_body_sha256"]),
            source_kind="layout stand-in rebuild (core drop glue)",
            boundary_basis="Complete .eh_frame .text FDE equal to one rustc 1.95.0 ThinLTO function outside relocation fields",
            evidence=rel + "/census.json",
            relocations=dict(path=rel + "/census.json", pointer=["records", i, "relocations"])))
    return dict(evidence_sha256={rel + "/census.json": census_sha, rel + "/bodies.bin": bodies_sha}, windows=windows)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--generate", type=Path)
    a = ap.parse_args()
    if a.generate:
        generate(a.generate)
    verify()
