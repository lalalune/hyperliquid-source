"""Vec<T>::push in node 115 rebuilt with layout stand-in element types (MIT).

  python3 census.py                     verify census.json and bodies.bin against the target
  python3 census.py --generate DIR      read the body from DIR/x86_64-unknown-linux-gnu/release/deps/vps-*.rcgu.o
                                        (after a RUSTFLAGS="-C save-temps" build of harness/) and write census.json, bodies.bin
Also the adapter for tools/register_census_delta.py.
"""
import argparse, glob, hashlib, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

WINDOW_PREFIX = "node115-vps-"
TARGET = ROOT / "artifacts/node/115/hl-node"
PLAN = [
    ("_ZN3vps2p1", 0x2e223f0, "consensus", 376, 0x2df9a70,
     "alloc::vec::Vec<T>::push, T of 376 bytes (align 8) whose drop glue is the consensus Message drop at 0x2df9a70; "
     "layout stand-in, concrete type not established; RawVec::grow_one through the GOT (upstream instance)"),
    ("_ZN3vps2q1", 0x3913e20, "foundation", 296, 0x38f74f0,
     "alloc::vec::Vec<T>::push, T of 296 bytes (align 8) whose drop glue is at 0x38f74f0; "
     "layout stand-in, concrete type not established; RawVec::grow_one through the GOT (upstream instance)"),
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
    for o in sorted(glob.glob(str(objdir) + "/x86_64-unknown-linux-gnu/release/deps/vps-*.rcgu.o")):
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
    found, records, blob = extract(objdir), [], b""
    for prefix, va, component, size, drop, label in PLAN:
        symbol, body, rel = found[prefix]
        offset, blob = len(blob), blob + body
        tgt = target_bytes(va, len(body))
        cmp = byte_progress.compare(body, tgt, rel)
        records.append(dict(id=WINDOW_PREFIX + "%x" % va, start=va, end=va + len(body), bytes=len(body), label=label,
                            component=component, element_size=size, element_drop=drop,
                            source_symbol=symbol, source_offset=offset, source_body_sha256=sha(body),
                            target_body_sha256=sha(tgt), relocation_qualified=cmp["relocation_qualified"],
                            raw_equal=body == tgt, relocations=rel))
    doc = dict(schema_version=1, issue=11389, target_sha256=sha(TARGET.read_bytes()), records=records)
    (HERE / "bodies.bin").write_bytes(blob)
    (HERE / "census.json").write_text(json.dumps(doc, indent=1) + chr(10), encoding="utf-8")


def rel32(va, b, off):
    return va + off + 4 + int.from_bytes(b[off:off + 4], "little", signed=True)


def verify():
    doc, blob = json.loads((HERE / "census.json").read_text(encoding="utf-8")), (HERE / "bodies.bin").read_bytes()
    bodies = dict()
    for r in doc["records"]:
        body = blob[r["source_offset"]:r["source_offset"] + r["bytes"]]
        tgt = target_bytes(r["start"], r["bytes"])
        assert sha(body) == r["source_body_sha256"] and sha(tgt) == r["target_body_sha256"], r["id"]
        assert byte_progress.compare(body, tgt, r["relocations"])["relocation_qualified"], r["id"]
        bodies[r["start"]] = (body, r["relocations"])
        dest = " ".join("+%d->%#x" % (x["offset"], rel32(r["start"], tgt, x["offset"])) for x in r["relocations"]
                        if tgt[x["offset"] - 1] == 0xe8)
        assert ("->%#x" % r["element_drop"]) in dest, r["id"]
        print("%#x %d B relocation-qualified, raw-equal %s, %d relocation fields; T %d B; direct calls %s" % (
            r["start"], r["bytes"], r["raw_equal"], len(r["relocations"]), r["element_size"], dest))
    for r in doc["records"]:
        for va, (body, rel) in bodies.items():
            if va != r["start"]:
                other = target_bytes(r["start"], r["bytes"])
                assert not byte_progress.compare(body, other, rel)["relocation_qualified"]
                print("control: body built for %#x rejected at %#x (element size differs)" % (va, r["start"]))
    print("%d windows, %d bytes, all relocation-qualified" % (len(doc["records"]), sum(r["bytes"] for r in doc["records"])))


def build_delta(records, bodies_sha, census_sha):
    rel = HERE.relative_to(ROOT).as_posix()
    windows = []
    for i, r in enumerate(records):
        windows.append(dict(
            id=r["id"], label=r["label"], component=r["component"], dependency="rust-alloc", target="node115",
            start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=rel + "/bodies.bin", encoding="binary", offset=r["source_offset"], length=r["bytes"],
                        body_sha256=r["source_body_sha256"]),
            source_kind="layout stand-in rebuild (alloc Vec::push, rustc 1.95.0 ThinLTO, jemalloc)",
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
