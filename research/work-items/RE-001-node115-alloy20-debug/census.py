"""Bind the #115 20-byte Alloy Debug methods."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-alloy20-debug-"
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "research/work-items/RE-002-node115-json-l1map-pair-seq")]
from compare import Target, SHA, require
from byte_progress import compare
import unwind_compare_115 as unwind

SITES = {
    0x1450870: (10, "vendored-crates", "Alloy 20-byte Debug", [0x644b208, 0x64740b0, 0x64dfba8]),
    0x26a0fd0: (13, "rust-core", "core Debug for reference to Alloy 20-byte value", [0x644f1c8]),
}
FMT = 0x144fb50
SSSE3 = 0x144ff90


def sha(data):
    return hashlib.sha256(data).hexdigest()


def observe(d):
    rows = {}
    for path in sorted(d.glob("addr.a*.o")):
        if not path.name.startswith(("addr.addr.", "addr.alloy_primitives-")):
            continue
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            tab = elf.get_section_by_name(".symtab")
            for s in tab.iter_symbols():
                size = s["st_size"]
                name = s.name
                if size not in (10, 13, 14, 319, 730) or not any(x in name for x in (
                        "fmt_hex17h", "Debug$GT$3fmt", "LowerHex$GT$3fmt", "encode_ssse317h")):
                    continue
                idx = s["st_shndx"]
                sec = elf.get_section(idx)
                require(s["st_value"] == 0 and s["st_info"]["type"] == "STT_FUNC"
                        and sec.data_size == size, "whole section")
                rels = elf.get_section_by_name(".rela"+sec.name)
                fields, names = [], []
                for r in rels.iter_relocations():
                    fields.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"], addend=r["r_addend"]))
                    names.append(tab.get_symbol(r["r_info_sym"]).name)
                frame = unwind.Object(path.read_bytes()).frame(idx, 0)
                require(name not in rows, "unique")
                rows[name] = sec.data(), fields, names, frame
    return rows


def verify(t, image, a, obj, name, targets):
    code, fields, names, frame = obj[name]
    raw = t.read(a, len(code))
    require(t.fde[a] == a+len(code) and len(fields) == len(targets), "extent")
    m = compare(code, raw, fields)
    require(m["relocation_qualified"], "comparison")
    for f, (off, kind, expected) in zip(fields, targets):
        require((f["offset"], f["kind"], f["addend"]) == (off, kind, -4), "relocation")
        require(a+off+4+struct.unpack_from("<i", raw, off)[0] == expected, "destination")
    target = image.frame(a)
    print(hex(a), unwind.differences(frame,target), frame["cfa"].hex(), target["cfa"].hex())
    if a not in SITES:
        require(unwind.differences(frame, target) == ["cfa"], "helper difference")
        short, long = sorted([frame["cfa"], target["cfa"]], key=len)
        require(long == short + bytes(4), "trailing nops")
    require((a not in SITES or unwind.cause(frame, target) == "equal") and target["lsda"] is None
            and unwind.cause(dict(frame, range=len(code)-1), target) == "range", "frame")
    return dict(start=a, end=t.fde[a], source_symbol=name, source_body_sha256=sha(code),
                target_body_sha256=sha(raw), target_hex=raw.hex(), source_hex=code.hex(),
                relocations=fields, references=names, destinations=[x[-1] for x in targets],
                comparison=m, cie=target["cie"].hex(), cfa=target["cfa"].hex())


def evidence(t, obj):
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    addr, = [k for k in obj if "address..Address" in k]
    ref, = [k for k in obj if "$RF$T" in k and len(obj[k][0]) == 13]
    fixed, = [k for k in obj if "fixed..FixedBytes" in k and "Debug" in k]
    lower, = [k for k in obj if "LowerHex" in k]
    require(obj[fixed][:2] == obj[addr][:2] and len(obj[lower][0]) == 14, "alternatives")
    fmt, = obj[addr][2]
    require(obj[ref][2] == [fmt] and "7fmt_hex" in fmt, "shared formatting path")
    cache, lut, init, simd = obj[fmt][2]
    require("cache5CACHE" in cache and "detect_and_initialize" in init and "encode_ssse3" in simd,
            "helper roles")
    require(t.rela[0x64dfa60] == (8,0,0x6500098) and t.rela[0x64dfa68] == (8,0,0x5cadd50),
            "feature detection")
    require(t.read(0x455d40, 16) == b"0123456789abcdef", "alphabet")
    helper = verify(t, image, FMT, obj, fmt, [(52,9,0x64dfa60),(90,2,0x455d40),
                                              (652,9,0x64dfa68),(679,4,SSSE3)])
    require(obj[simd][2][-2:] == [lut,lut], "alphabet references")
    constants = [0x4503b0,0x455d40]
    require(t.read(constants[0],16) == bytes([15])*16, "mask")
    enc = verify(t, image, SSSE3, obj, simd, [(21,2,constants[0]),(29,2,constants[1]),
                                              (174,2,0x455d40),(294,2,0x455d40)])
    enc["target_constants"] = [t.read(x,16).hex() for x in constants]
    records = []
    bodies = b""
    for a, name in zip(SITES, [addr, ref]):
        n, _, _, sites = SITES[a]
        r = verify(t, image, a, obj, name, [(n-4,4,FMT)])
        require(sorted(p for p,v in t.rela.items() if v == (8,0,a)) == sites, "references")
        header = (0,20,1) if a == 0x1450870 else (0,8,8)
        for p in sites:
            if p != 0x64dfba8:
                require(t.read(p-24,24) == struct.pack("<3Q",*header)
                        and all(q not in t.rela for q in range(p-24,p)), "descriptor")
        body = obj[name][0]
        require(body.endswith(bytes.fromhex("ba01000000e900000000")), "prefix argument")
        for i in range(n):
            trial = bytearray(t.read(a,n))
            trial[i] ^= 1
            good = compare(body, trial, r["relocations"])["relocation_qualified"]
            require(not good if i < n-4 else good and a+n+struct.unpack("<i",trial[-4:])[0] != FMT, "mutation")
        r.update(source_offset=len(bodies), sites=sites, header=header)
        bodies += body
        records.append(r)
    return bodies, dict(target_sha256=SHA, records=records, helper=helper, encoder=enc,
                        alternative=fixed, lower_hex=obj[lower][0].hex())


# Compared here as controls. Other packets on main hold these windows.
REGISTERED_ELSEWHERE = {0x1450870}


def build_delta(records, bodies_sha, census_sha):
    src = (HERE/"bodies.bin").relative_to(ROOT).as_posix()
    ev = (HERE/"census.json").relative_to(ROOT).as_posix()
    windows = []
    for i, (a,r) in enumerate(zip(SITES, records, strict=True)):
        n, dep, label, _ = SITES[a]
        require(a == r["start"] and r["comparison"]["relocation_qualified"], "entry")
        if r.get("end") != a + n:
            raise ValueError("record end mismatch for %#x: %r != %#x" % (a, r.get("end"), a + n))
        if a in REGISTERED_ELSEWHERE:
            continue
        windows.append(dict(id=WINDOW_PREFIX+f"{a:x}", target="node115", component="foundation",
            dependency=dep, source_kind="published-crate rebuild", label=f"{label} ({a:#x})",
            boundary_basis="Entire .text FDE, STT_FUNC, descriptor, CFI and tail to shared fmt_hex",
            start=a, end=a+n, target_body_sha256=r["target_body_sha256"], evidence=ev,
            source=dict(path=src, encoding="binary", offset=r["source_offset"], length=n,
                        body_sha256=r["source_body_sha256"]),
            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("first", type=Path)
    ap.add_argument("second", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    require(not args.first.samefile(args.second), "independent builds")
    obj = observe(args.first)
    require(obj == observe(args.second), "build agreement")
    body, doc = evidence(Target(), obj)
    print("node115", SHA, "two builds identical")
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
        print(name, sha(data))
    for r in doc["records"] + [doc["helper"],doc["encoder"]]:
        print(hex(r["start"]), r["comparison"], [hex(a) for a in r["destinations"]])
