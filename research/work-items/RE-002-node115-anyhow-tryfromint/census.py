"""anyhow 1.0.86 functions for E = core::num::TryFromIntError in node 115, rebuilt from source (MIT).

  python3 census.py                     verify census.json and bodies.bin against the target
  python3 census.py --generate DIR      read bodies from DIR/x86_64-unknown-linux-gnu/release/deps/ahtfi-*.rcgu.o
                                        (after a RUSTFLAGS="-C save-temps" build of harness/) and write census.json, bodies.bin
Also the adapter for tools/register_census_delta.py. The ErrorVTable at VTABLE holds object_downcast, whose
16-byte TypeId constant equals TypeId::of::<TryFromIntError>() under rustc 1.95.0 (TYPEID, printed by the harness).
"""
import argparse, glob, hashlib, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

WINDOW_PREFIX = "node115-ahtfi-"
TARGET = ROOT / "artifacts/node/115/hl-node"
VTABLE = 0x6444ca8
TYPEID = "8ecefdea75b681bab4be3e59881f47c6"
REGISTER = (0x2a023e0,)  # from and object_downcast are already registered (FDE twins); compared here, not credited
PLAN = [
    ("construct", "_ZN6anyhow5error31_$LT$impl$u20$anyhow..Error$GT$9construct", 0x2a023e0,
     "anyhow 1.0.86 Error::construct::<core::num::TryFromIntError> (ErrorVTable 0x6444ca8)"),
    ("from", "_ZN6anyhow5error72_$LT$impl$u20$core..convert..From$LT$E$GT$$u20$for$u20$anyhow..Error$GT$4from", 0x2a02640,
     "anyhow 1.0.86 <anyhow::Error as From<core::num::TryFromIntError>>::from"),
    ("object_downcast", "_ZN6anyhow5error15object_downcast", 0x2a01d00,
     "anyhow 1.0.86 object_downcast::<core::num::TryFromIntError> (ErrorVTable 0x6444ca8 slot 3)"),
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


def vtable_slots():
    from elftools.elf.elffile import ELFFile
    with TARGET.open("rb") as f:
        rela = ELFFile(f).get_section_by_name(".rela.dyn")
        rel = dict((r["r_offset"], r["r_addend"]) for r in rela.iter_relocations())
    return [rel.get(VTABLE + 8 * i) for i in range(6)]


def extract(objdir):
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    out = dict()
    for o in sorted(glob.glob(str(objdir) + "/x86_64-unknown-linux-gnu/release/deps/ahtfi-*.rcgu.o")):
        e = ELFFile(open(o, "rb"))
        for sym in e.get_section_by_name(".symtab").iter_symbols():
            for key, prefix, _, _ in PLAN:
                if sym.name.startswith(prefix) and sym["st_size"]:
                    a, n, ix = sym["st_value"], sym["st_size"], sym["st_shndx"]
                    rel = []
                    for rs in e.iter_sections():
                        if isinstance(rs, RelocationSection) and rs["sh_info"] == ix:
                            rel += [dict(offset=r["r_offset"] - a, width=4, kind=r["r_info_type"], addend=r["r_addend"])
                                    for r in rs.iter_relocations() if a <= r["r_offset"] < a + n]
                    out[key] = (sym.name, e.get_section(ix).data()[a:a + n], sorted(rel, key=lambda r: r["offset"]))
    return out


def generate(objdir):
    found, records, blob = extract(objdir), [], b""
    for i, (key, _, va, label) in enumerate(PLAN):
        symbol, body, rel = found[key]
        offset, blob = len(blob), blob + body
        tgt = target_bytes(va, len(body))
        cmp = byte_progress.compare(body, tgt, rel)
        records.append(dict(id=WINDOW_PREFIX + "%x" % va, start=va, end=va + len(body), bytes=len(body), label=label,
                            source_symbol=symbol, source_offset=offset, source_body_sha256=sha(body),
                            target_body_sha256=sha(tgt), relocation_qualified=cmp["relocation_qualified"],
                            raw_equal=body == tgt, relocations=rel))
    doc = dict(schema_version=1, issue=11389, target_sha256=sha(TARGET.read_bytes()), vtable=VTABLE, typeid=TYPEID,
               records=records)
    (HERE / "bodies.bin").write_bytes(blob)
    (HERE / "census.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")


def rel32(va, b, off):
    return va + off + 4 + struct.unpack("<i", b[off:off + 4])[0]


def verify():
    doc, blob = json.loads((HERE / "census.json").read_text(encoding="utf-8")), (HERE / "bodies.bin").read_bytes()
    slots = vtable_slots()
    print("ErrorVTable %#x slots: %s" % (VTABLE, " ".join("%#x" % s for s in slots)))
    for r in doc["records"]:
        body = blob[r["source_offset"]:r["source_offset"] + r["bytes"]]
        tgt = target_bytes(r["start"], r["bytes"])
        assert sha(body) == r["source_body_sha256"] and sha(tgt) == r["target_body_sha256"], r["id"]
        assert byte_progress.compare(body, tgt, r["relocations"])["relocation_qualified"], r["id"]
        dest = " ".join("+%d->%#x" % (x["offset"], rel32(r["start"], tgt, x["offset"])) for x in r["relocations"])
        print("%#x %4d B relocation-qualified, raw-equal %s; rip-relative fields %s" % (r["start"], r["bytes"], r["raw_equal"], dest))
    rec = dict((r["start"], r) for r in doc["records"])
    down = rec[0x2a01d00]
    assert slots[3] == down["start"], "downcast is not slot 3"
    const = rel32(down["start"], target_bytes(down["start"], down["bytes"]), down["relocations"][0]["offset"])
    tid = target_bytes(const, 16).hex()
    assert tid == TYPEID, tid
    print("object_downcast compares TypeId at %#x = %s = TypeId::of::<TryFromIntError>() (rustc 1.95.0)" % (const, tid))
    con = rec[0x2a023e0]
    lea = rel32(con["start"], target_bytes(con["start"], con["bytes"]), con["relocations"][0]["offset"])
    assert lea == VTABLE, hex(lea)
    print("construct loads ErrorVTable %#x; from calls construct: %s" % (lea, any(
        rel32(0x2a02640, target_bytes(0x2a02640, 31), x["offset"]) == 0x2a023e0 for x in rec[0x2a02640]["relocations"])))
    print("%d windows, %d bytes, all relocation-qualified" % (len(doc["records"]), sum(r["bytes"] for r in doc["records"])))
    new = [r for r in doc["records"] if r["start"] in REGISTER]
    print("registered by this packet: %d window, %d bytes (%s); the others were already registered" % (
        len(new), sum(r["bytes"] for r in new), " ".join("%#x" % r["start"] for r in new)))


def build_delta(records, bodies_sha, census_sha):
    rel = HERE.relative_to(ROOT).as_posix()
    windows = []
    for i, r in enumerate(records):
        if r["start"] not in REGISTER:
            continue
        windows.append(dict(
            id=r["id"], label=r["label"], component="foundation", dependency="vendored-crates", target="node115",
            start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=rel + "/bodies.bin", encoding="binary", offset=r["source_offset"], length=r["bytes"],
                        body_sha256=r["source_body_sha256"]),
            source_kind="published-crate rebuild (anyhow 1.0.86, rustc 1.95.0 ThinLTO, jemalloc)",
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
