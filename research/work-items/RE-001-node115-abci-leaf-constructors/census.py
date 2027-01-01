"""RE-001 static #115 ABCI buffered BLAKE3 leaf constructors."""
import argparse
import csv
from io import BytesIO
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HELPERS = HERE.parent / "RE-001-node115-map-choice-drops/census.py"
HARNESS = HERE.parent / "RE-010-node115-l1-shared-hash-byte-matches/harness"
LEDGER = HERE.parent / "RE-001-node115-fde-residual-ledger-s3/residual.tsv"
common = runpy.run_path(str(HELPERS))
sha, check, destination, twins, frame_at, compare, eh_frame_records = (
    common[k] for k in "sha check destination twins frame_at compare eh_frame_records".split())
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-abci-leaf-constructor-"
CARGO = "cargo +1.95.0 build --offline --locked --release -j4 -p blake3 -p tikv-jemallocator"
FLAGS = "-Csave-temps -Csymbol-mangling-version=v0"
RUST = ("rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes "
        "-Csymbol-mangling-version=v0 -Ccodegen-units=16 "
        "-Clinker=true -Csave-temps -Clto=thin")
# descriptor, size, alignment, visitor, constructor entry, optional jump slot
DESCRIPTORS = {
    0x14193f0: (0x63fd958, 1, 1, 0x1419620, 0x14193f0, None),
    0x14196d0: (0x642e330, 8, 8, 0x14199b0, 0x14196d0, None),
    0x1419a60: (0x6484808, 4, 4, 0x4305830, 0x4305820, 0x64df4e0),
    0x1419df0: (0x649cab0, 0, 1, 0x4d3f7f0, 0x1419df0, None),
    0x141a020: (0x6476f30, 4, 4, 0x150d550, 0x150d540, 0x64df4f8),
}
REGISTER = list(DESCRIPTORS)
GOT = {0x64df480: (0x6355830, "_rjem_malloc"), 0x64df488: (0x160bee0, "Platform6detect"),
       0x64df490: (0x141e251, "handle_alloc_error"), 0x64df498: (0x141e264, "handle_error"),
       0x64df4a0: (0x635de30, "_rjem_sdallocx")}
IV = 0x457ae0
RESUME = 0x63f0a50
SLOTS = [0x64df480, 0x64df488, IV, IV+16, 0x64df480, 0x64df490, 0x64df498, 0x64df4a0, RESUME]


def build(deps, control=False):
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    blake, = deps.glob("libblake3-*.rlib")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        flags = ["--cfg", "control"] if control else []
        subprocess.run(RUST.split()+flags+["-L", f"dependency={deps}", "--extern",
                       f"tikv_jemallocator={jem}", "--extern", f"blake3={blake}",
                       "probe.rs", "--out-dir", tmp], cwd=HERE, check=True)
        return {p.name: p.read_bytes() for p in Path(tmp).glob("probe.*.rcgu.o") if ".probe." in p.name or ".blake3." in p.name}


def select(objects):
    hits = []
    for blob in objects.values():
        elf = ELFFile(BytesIO(blob))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if (sym["st_size"] and sym["st_info"]["type"] == "STT_FUNC"
                    and sym.name.endswith("5probe4leaf")):
                hits.append((elf, sym))
    check(len(hits) == 1, "ambiguous leaf")
    return hits[0]


def unwind(elf, sym, frame, data):
    tab = elf.get_section_by_name(".symtab")
    reloc = elf.get_section_by_name(".rela.eh_frame")
    refs = {r["r_offset"]: tab.get_symbol(r["r_info_sym"])["st_shndx"]
            for r in reloc.iter_relocations() if r["r_info_type"] == 2 and r["r_addend"] == 0}
    off, = [p for p, idx in refs.items() if idx == sym["st_shndx"]]
    src = frame_at(elf.get_section_by_name(".eh_frame").data(), off-8)
    dst = frame_at(data, frame["fde"])
    lsda = elf.get_section(refs[off+9])
    check(lsda.name == ".gcc_except_table." + sym.name and len(lsda.data()) == 28,
          "LSDA reference")
    pos = frame["lsda"]
    check(data[pos:pos+len(lsda.data())] == lsda.data(), "exception table")
    check(src[12:17] == dst[12:17] == struct.pack("<IB",sym["st_size"],4)
          and src[21:].rstrip(b"\0") == dst[21:].rstrip(b"\0"), "CFI program")
    return dict(object_frame=src.hex(), target_frame=dst.hex(), lsda_hex=lsda.data().hex())


def reject(fn, expected, *args):
    try:
        fn(*args)
    except ValueError as e:
        check(str(e) == expected, "unexpected control rejection " + str(e))
    else:
        raise ValueError("accepted corruption: "+expected)


def analyze(data, objects):
    _, frames = eh_frame_records(data)
    index = {f["start"]: f for f in frames}
    node = ELFFile(BytesIO(data))
    section = node.get_section_by_name(".text")
    text, base = section.data(), section["sh_addr"]

    def read(va, n):
        off, = node.address_offsets(va)
        return data[off:off+n]

    dynamic = node.get_section_by_name(".rela.dyn")
    rel = {a:v for a,t,v in struct.iter_unpack("<QQq", dynamic.data()) if t == 8}
    check(all(rel[k] == v for k,(v,_) in GOT.items()), "GOT")
    stub = read(RESUME,6)
    slot = common["rel32"](stub, RESUME, 2)
    plt, = [r for r in node.get_section_by_name(".rela.plt").iter_relocations()
            if r["r_offset"] == slot and r["r_info_type"] == 7]
    check(stub[:2] == b"\xff\x25" and node.get_section_by_name(".dynsym").get_symbol(
          plt["r_info_sym"]).name == "_Unwind_Resume", "unwind import")
    rows = {int(r["start_va"],16): r for r in csv.DictReader(LEDGER.open(),delimiter="\t")}
    elf, sym = select(objects)
    tab = elf.get_section_by_name(".symtab")
    sec = elf.get_section(sym["st_shndx"])
    body = sec.data()
    check(sec.name == ".text."+sym.name and sym["st_value"] == 0 and
          len(body) == sym["st_size"] == 552, "object extent")
    table = elf.get_section_by_name(".rela"+sec.name)
    check(table["sh_info"] == sym["st_shndx"], "RELA section")
    masks, roles = [], []
    for r, dest in zip(table.iter_relocations(),SLOTS,strict=True):
        off, kind, add = r["r_offset"], r["r_info_type"], r["r_addend"]
        s = tab.get_symbol(r["r_info_sym"])
        check(body[off:off+4] == bytes(4), "object field")
        role = dict(symbol=s.name.split(".llvm.")[0],destination=dest)
        if dest in GOT:
            addr, name = GOT[dest]
            check(kind == 9 and add == -4 and s.name.endswith(name)
                  and body[off-2:off] == b"\xff\x15", "GOT call")
            role["points_to"] = addr
        elif dest == RESUME:
            check(kind == 4 and add == -4 and s.name == "_Unwind_Resume"
                  and body[off-1] == 0xe8, "resume PLT")
            role.update(stub=stub.hex(), plt_slot=slot)
        else:
            check(kind == 2 and add == dest-IV-4 and body[off-3:off] in
                  (b"\x0f\x10\x0d",b"\x0f\x10\x15"), "IV operands")
            found = []
            for other in objects.values():
                owner = ELFFile(BytesIO(other))
                for item in owner.get_section_by_name(".symtab").get_symbol_by_name(s.name) or []:
                    if isinstance(item["st_shndx"],int):
                        pos = item["st_value"]
                        found.append(owner.get_section(item["st_shndx"]).data()[pos:pos+32])
            check(found == [read(IV,32)], "IV content")
            role["data_hex"] = found[0][add+4:add+20].hex()
        roles.append(role)
        masks.append(dict(offset=off,width=4,kind=kind,addend=add))
    copies = twins(text,base,body,masks,frames)
    check([c for c in copies if c["slots"] == SLOTS] ==
          [dict(start=a,slots=SLOTS) for a in REGISTER], "strict twin census")
    print("matched FDEs",len(copies),"strict",len(REGISTER),"one object body")
    records = []
    for va, (desc, size, align, visit, entry, jump) in DESCRIPTORS.items():
        frame, row = index[va],rows[va]
        check(frame["end"] == va+len(body) == int(row["end_va"],16)
              and not row["same_neighbour_attribution_inference"], "S3 range")
        check(read(desc+8,16) == struct.pack("<QQ",size,align)
              and rel[desc+24] == visit and rel[desc+32] == entry, "descriptor")
        route = dict(address=desc,size=size,alignment=align,visitor=visit,constructor=entry)
        if jump is not None:
            for veneer, via, to in [(entry,jump,va), (visit,0x64df4e8,0x1419c90)
                                    if va == 0x1419a60 else (visit,0x64df5f8,0x141bdb0)]:
                code = read(veneer,6)
                check(code[:2] == b"\xff\x25" and rel[via] == to, "veneer")
                destination(code,veneer,2,via)
                route.setdefault("jumps",[]).append(dict(site=veneer,slot=via,target=to,code=code.hex()))
        else:
            check(entry == va, "direct constructor")
        raw = read(va,len(body))
        metrics = compare(body,raw,masks)
        check(metrics["relocation_qualified"],"object mismatch")
        edges = []
        for field, role in zip(masks,roles,strict=True):
            off = field["offset"]
            destination(raw,va,off,role["destination"])
            edges.append(dict(**role,operand=va+off,target_field=raw[off:off+4].hex()))
            bad = bytearray(raw)
            bad[off] ^= 1
            check(compare(body,bad,masks)["relocation_qualified"], "mask-only control")
            reject(destination,"redirected operand",bad,va,off,role["destination"])
        record = dict(**frame,**metrics,**unwind(elf,sym,frame,data),name=sym.name,
                      source_offset=0,source_body_sha256=sha(body),target_body_sha256=sha(raw),
                      relocations=masks,edges=edges,descriptor=route,
                      incoming_relative_slots=sorted(k for k,v in rel.items() if v == va))
        records.append(record)
        fields = {m["offset"]+i for m in masks for i in range(4)}
        for pos in set(range(len(raw)))-fields:
            bad = bytearray(raw)
            bad[pos] ^= 1
            check(not compare(body,bad,masks)["relocation_qualified"], "bit control")
        try:
            compare(body[:-1],raw,masks)
        except ValueError:
            pass
        else:
            raise ValueError("truncation")
        damaged = bytearray(data)
        for at, reason in [(frame["fde"]+21, "CFI program"), (frame["lsda"], "exception table")]:
            damaged[at] ^= 1
            reject(unwind,reason,elf,sym,frame,damaged)
            damaged[at] ^= 1
        print(hex(va),metrics["raw_equal_bytes"],"/ 552 raw, 516 outside nine RELA,",
              len(record["incoming_relative_slots"]), "relative slots")
    return records,body


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        if r["start"] not in REGISTER:
            continue
        check(r["relocation_qualified"], "unqualified")
        if r["bytes"] != r["end"] - r["start"]:
            raise ValueError("record byte length mismatch: %r != %r" % (r["bytes"], r["end"] - r["start"]))
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label=f"ABCI snapshot BLAKE3 leaf constructor via descriptor {r['descriptor']['address']:#x}",
                            component="abci", target="node115", start=r["start"], end=r["end"],
                            target_body_sha256=r["target_body_sha256"],
                            source=dict(path=code, offset=r["source_offset"], length=r["bytes"],
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            source_kind="first-party clean-room rebuild",
                            boundary_basis="Complete #115 FDE and rustc STT_FUNC with corresponding CFI",
                            evidence=evidence,
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/abci-constructor-deps")
    args = parser.parse_args()
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == DIGEST, "target")
    version = subprocess.check_output(["rustc","+1.95.0","-Vv"],text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "rustc")
    deps = args.target_dir.resolve()
    subprocess.run(CARGO.split()+["--target-dir",deps], cwd=HARNESS,
                   env=dict(os.environ,RUSTFLAGS=FLAGS),check=True)
    lib = deps/"release/deps"
    objects = build(lib)
    check(objects == build(lib), "nondeterministic objects")
    records, blob = analyze(data, objects)
    elf, sym = select(build(lib,True))
    negative = elf.get_section(sym["st_shndx"]).data()
    check(len(negative) == 492,"control length")
    print("RE-001 #115",DIGEST,"two identical builds,",len(objects),"objects")
    print("bit flips, redirects, truncation, CFI and LSDA corruption rejected. Box::new control:",len(negative),"bytes")
    files = [HERE/"probe.rs",HELPERS,ROOT/"src/node115-db/src/snapshot_root.rs",HARNESS/"Cargo.lock",HARNESS/"Cargo.toml",LEDGER]
    doc = dict(target_sha256=DIGEST,cargo=CARGO,rustflags=FLAGS,rustc=RUST,compiler=version,builds=2,
               control=dict(flags="--cfg control",length=len(negative),sha256=sha(negative)),
               inputs={str(f.relative_to(ROOT)):sha(f.read_bytes()) for f in files},records=records)
    for name, payload in (("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.generate:
            path.write_bytes(payload)
        check(path.read_bytes() == payload, "stale " + name)
    if args.register:
        from register_census_delta import register
        register(HERE)
        root = ROOT/"research/byte-windows.json"
        path = ROOT/"research/byte-windows/fp-abci.json"
        reg, shard = [json.loads(p.read_bytes()) for p in (root, path)]
        rows = reg["windows"][-len(REGISTER):]
        check([w["id"] for w in rows] == [WINDOW_PREFIX + format(a, "x") for a in REGISTER],
              "unexpected registration")
        check(str(path.relative_to(ROOT)) in reg["shards"], "missing shard")
        shard["windows"].extend(rows)
        del reg["windows"][-len(REGISTER):]
        for file, payload in ((root,reg),(path,shard)):
            file.write_text(json.dumps(payload, separators=(",", ":")) + "\n")
