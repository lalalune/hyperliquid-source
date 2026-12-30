"""anyhow 1.0.86 object_drop and object_drop_front for ErrorImpl<TryFromIntError> in node 115 (MIT).

  python3 census.py                     verify census.json and bodies.bin against the target
  python3 census.py --generate DIR      read bodies from DIR/main/release/deps/ahtfd-*.rcgu.o and the control build in
                                        DIR/control (after build.sh) and write census.json, bodies.bin
Also the adapter for tools/register_census_delta.py.
"""
import argparse, glob, hashlib, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

WINDOW_PREFIX = "node115-ahtfd-"
TARGET = ROOT / "artifacts/node/115/hl-node"
VEC_FRAME_DROP = 0x2325e00
UNWIND_RESUME = 0x63f0a50
PLAN = [
    ("_ZN6anyhow5error11object_drop17h", 0x2a018e0,
     "anyhow 1.0.86 error::object_drop::<TryFromIntError> (ErrorVTable 0x6444ca8 slot 0): drops Option<Backtrace> with "
     "the LazyLock<Capture> drop inlined (calls <Vec<BacktraceFrame> as Drop>::drop 0x2325e00), frees the 0x38-byte box"),
    ("_ZN6anyhow5error17object_drop_front17h", 0x2a01f70,
     "anyhow 1.0.86 error::object_drop_front::<TryFromIntError> (ErrorVTable 0x6444ca8 slot 4, object_drop_rest): "
     "same body as object_drop because TryFromIntError is zero-sized"),
]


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
    out = dict()
    for o in sorted(glob.glob(str(objdir) + "/release/deps/ahtfd-*.rcgu.o")):
        e = ELFFile(open(o, "rb"))
        for sym in e.get_section_by_name(".symtab").iter_symbols():
            for prefix, *_ in PLAN:
                if sym.name.startswith(prefix) and sym["st_size"]:
                    a, n, ix = sym["st_value"], sym["st_size"], sym["st_shndx"]
                    rel = []
                    for rs in e.iter_sections():
                        if isinstance(rs, RelocationSection) and rs["sh_info"] == ix:
                            rel += [dict(offset=r["r_offset"] - a, width=4, kind=r["r_info_type"], addend=r["r_addend"])
                                    for r in rs.iter_relocations() if a <= r["r_offset"] < a + n]
                    out[prefix] = (sym.name, e.get_section(ix).data()[a:a + n], sorted(rel, key=lambda r: r["offset"]))
    return out


def generate(objdir):
    found, records, blob = extract(Path(objdir) / "main"), [], b""
    control = extract(Path(objdir) / "control")
    for prefix, va, label in PLAN:
        symbol, body, rel = found[prefix]
        offset, blob = len(blob), blob + body
        tgt = target_bytes(va, len(body))
        cmp = byte_progress.compare(body, tgt, rel)
        csym, cbody, crel = control[prefix]
        records.append(dict(id=WINDOW_PREFIX + "%x" % va, start=va, end=va + len(body), bytes=len(body), label=label,
                            source_symbol=symbol, source_offset=offset, source_body_sha256=sha(body),
                            target_body_sha256=sha(tgt), relocation_qualified=cmp["relocation_qualified"],
                            raw_equal=body == tgt, relocations=rel,
                            control_bytes=len(cbody), control_body_sha256=sha(cbody)))
    doc = dict(schema_version=1, issue=11389, target_sha256=sha(TARGET.read_bytes()), records=records)
    (HERE / "bodies.bin").write_bytes(blob)
    (HERE / "census.json").write_text(json.dumps(doc, indent=1) + chr(10), encoding="utf-8")


def rel32(va, b, off):
    return va + off + 4 + int.from_bytes(b[off:off + 4], "little", signed=True)


def verify():
    doc, blob = json.loads((HERE / "census.json").read_text(encoding="utf-8")), (HERE / "bodies.bin").read_bytes()
    for r in doc["records"]:
        body = blob[r["source_offset"]:r["source_offset"] + r["bytes"]]
        tgt = target_bytes(r["start"], r["bytes"])
        assert sha(body) == r["source_body_sha256"] and sha(tgt) == r["target_body_sha256"], r["id"]
        assert byte_progress.compare(body, tgt, r["relocations"])["relocation_qualified"], r["id"]
        dest = [rel32(r["start"], tgt, x["offset"]) for x in r["relocations"] if tgt[x["offset"] - 1] == 0xe8]
        assert dest == [VEC_FRAME_DROP, UNWIND_RESUME], (r["id"], [hex(d) for d in dest])
        assert r["control_bytes"] != r["bytes"], r["id"]
        print("%#x %d B relocation-qualified, raw-equal %s, %d relocation fields; direct calls %s; control build %d B" % (
            r["start"], r["bytes"], r["raw_equal"], len(r["relocations"]), " ".join(hex(d) for d in dest),
            r["control_bytes"]))
    a, b = doc["records"]
    assert a["source_body_sha256"] == b["source_body_sha256"]
    print("object_drop and object_drop_front bodies are identical (zero-sized E)")
    print("%d windows, %d bytes, all relocation-qualified" % (len(doc["records"]), sum(r["bytes"] for r in doc["records"])))


def build_delta(records, bodies_sha, census_sha):
    rel = HERE.relative_to(ROOT).as_posix()
    windows = []
    for i, r in enumerate(records):
        windows.append(dict(
            id=r["id"], label=r["label"], component="foundation", dependency="vendored-crates", target="node115",
            start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=rel + "/bodies.bin", encoding="binary", offset=r["source_offset"], length=r["bytes"],
                        body_sha256=r["source_body_sha256"]),
            source_kind="published-crate rebuild (anyhow 1.0.86, rustc 1.95.0 ThinLTO, jemalloc, 4 codegen units)",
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
