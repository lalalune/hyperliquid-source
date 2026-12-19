"""alloy_sol_types::utils::as_offset in node 115 rebuilt from alloy-sol-types 1.6.1 (MIT).

  python3 census.py                     verify census.json and bodies.bin against the target
  python3 census.py --generate DIR      read the body from DIR/x86_64-unknown-linux-gnu/release/deps/solas-*.rcgu.o
                                        (after a RUSTFLAGS="-C save-temps" build of harness/) and write census.json, bodies.bin
Also the adapter for tools/register_census_delta.py.
"""
import argparse, glob, hashlib, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

WINDOW_PREFIX = "node115-solas-"
TARGET = ROOT / "artifacts/node/115/hl-node"
SYMBOL = "_ZN15alloy_sol_types5utils9as_offset"
STARTS = ["0x3897760"]
LABEL = ("alloy_sol_types::utils::as_offset (alloy-sol-types 1.6.1, #[inline] copy in a downstream crate with "
         "Error::type_check_fail inlined and const_hex 1.14.1 encode called; Ok tag 0xc = 12 Error variants)")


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
    for o in sorted(glob.glob(str(objdir) + "/x86_64-unknown-linux-gnu/release/deps/solas-*.rcgu.o")):
        e = ELFFile(open(o, "rb"))
        for sym in e.get_section_by_name(".symtab").iter_symbols():
            if sym.name.startswith(SYMBOL) and sym["st_size"]:
                a, n, ix = sym["st_value"], sym["st_size"], sym["st_shndx"]
                rel = []
                for rs in e.iter_sections():
                    if isinstance(rs, RelocationSection) and rs["sh_info"] == ix:
                        rel += [dict(offset=r["r_offset"] - a, width=4, kind=r["r_info_type"], addend=r["r_addend"])
                                for r in rs.iter_relocations() if a <= r["r_offset"] < a + n]
                return sym.name, e.get_section(ix).data()[a:a + n], sorted(rel, key=lambda r: r["offset"])
    raise SystemExit("as_offset not found under " + str(objdir))


def generate(objdir):
    symbol, body, rel = extract(objdir)
    records = []
    for s in STARTS:
        va = int(s, 16)
        tgt = target_bytes(va, len(body))
        cmp = byte_progress.compare(body, tgt, rel)
        records.append(dict(id=WINDOW_PREFIX + s[2:], start=va, end=va + len(body), bytes=len(body), label=LABEL,
                            source_symbol=symbol, source_offset=0, source_body_sha256=sha(body),
                            target_body_sha256=sha(tgt), relocation_qualified=cmp["relocation_qualified"],
                            raw_equal=body == tgt, relocations=rel))
    doc = dict(schema_version=1, issue=11389, target_sha256=sha(TARGET.read_bytes()), records=records)
    (HERE / "bodies.bin").write_bytes(body)
    (HERE / "census.json").write_text(json.dumps(doc, indent=1) + "\n")


def rel32(va, b, off):
    return va + off + 4 + int.from_bytes(b[off:off + 4], "little", signed=True)


def verify():
    doc, blob = json.loads((HERE / "census.json").read_text()), (HERE / "bodies.bin").read_bytes()
    for r in doc["records"]:
        body = blob[r["source_offset"]:r["source_offset"] + r["bytes"]]
        tgt = target_bytes(r["start"], r["bytes"])
        assert sha(body) == r["source_body_sha256"] and sha(tgt) == r["target_body_sha256"], r["id"]
        assert byte_progress.compare(body, tgt, r["relocations"])["relocation_qualified"], r["id"]
        tag = body.index(bytes([0xb1, 0x0c]))
        bad = bytearray(body)
        bad[tag + 1] = 0x0d
        assert not byte_progress.compare(bytes(bad), tgt, r["relocations"])["relocation_qualified"], r["id"]
        call, lea = [x["offset"] for x in r["relocations"]]
        s = rel32(r["start"], tgt, lea)
        print(f"{r["start"]:#x} {r["bytes"]} B relocation-qualified, raw-equal {r["raw_equal"]}, "
              f"{len(r["relocations"])} relocation fields")
        print(f"  call field +{call} -> {rel32(r["start"], tgt, call):#x}; lea field +{lea} -> {s:#x} "
              f"{target_bytes(s, 14)!r}")
        print(f"  Ok tag byte +{tag + 1} = 0x0c; the 1.7.3/1.8.1 tag 0x0d is rejected")
    print(f"{len(doc["records"])} window(s), {sum(r["bytes"] for r in doc["records"])} bytes, all relocation-qualified")


def build_delta(records, bodies_sha, census_sha):
    rel = HERE.relative_to(ROOT).as_posix()
    windows = []
    for i, r in enumerate(records):
        windows.append(dict(
            id=r["id"], label=r["label"], component="foundation", dependency="vendored-crates", target="node115",
            start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=rel + "/bodies.bin", encoding="binary", offset=r["source_offset"], length=r["bytes"],
                        body_sha256=r["source_body_sha256"]),
            source_kind="published-crate rebuild (alloy-sol-types 1.6.1, const-hex 1.14.1, rustc 1.95.0 ThinLTO)",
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
