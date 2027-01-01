"""RE-001 static #115 BufWriter<blake3::Hasher> drop."""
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
sha, check, destination, incoming, twins, frame_at, compare, eh_frame_records = (
    common[k] for k in "sha check destination incoming twins frame_at compare eh_frame_records".split())
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-blake3-buffer-drop-"
CARGO = "cargo +1.95.0 build --offline --locked --release -j4 -p blake3 -p tikv-jemallocator"
FLAGS = "-Csave-temps -Csymbol-mangling-version=v0"
RUST = ("rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes "
        "-Csymbol-mangling-version=v0 -Ccodegen-units=16 "
        "-Clinker=true -Csave-temps -Clto=thin")
ROOT_VA = 0x141b0e0
REGISTER = [ROOT_VA]
MOVE, RESUME = 0x64df568, 0x63f0a50
GOT = {0x64df510: (0x160b3a0, "Hasher6update"), 0x64df570: (0x16817e0, "slice_index_fail"),
       0x64df578: (0x5caa040, "BufGuard"), 0x64df4c0: (0x1680cab, "panic_in_cleanup")}
LOC = {0x64c34d0: (0x448479,88,211,29), 0x64c3960: (0x44d3f6,79,1020,51)}
SLOTS = [0x64df510,MOVE,0x64c34d0,0x64df570,0x64c3960,0x64df570,0x64df578,RESUME,0x64df4c0]


def build(deps):
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    blake, = deps.glob("libblake3-*.rlib")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        subprocess.run(RUST.split()+["-L", f"dependency={deps}", "--extern",
                       f"tikv_jemallocator={jem}", "--extern", f"blake3={blake}",
                       "probe.rs", "--out-dir", tmp], cwd=HERE, check=True)
        return {p.name: p.read_bytes() for p in Path(tmp).glob("probe.*.rcgu.o") if ".probe." in p.name or ".std-" in p.name}


def select(objects):
    hits = []
    for blob in objects.values():
        elf = ELFFile(BytesIO(blob))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if (sym["st_size"] and sym["st_info"]["type"] == "STT_FUNC"
                    and "9BufWriter" in sym.name and "6Hasher" in sym.name and "Drop4drop" in sym.name):
                hits.append((elf, sym))
    check(len(hits) == 1, "ambiguous BufWriter drop")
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
    check(lsda.name == ".gcc_except_table." + sym.name and len(lsda.data()) == 44,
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
    va = ROOT_VA
    row, frame = rows[va],index[va]
    check(int(row["end_va"],16) == frame["end"] == va+255 and not row["same_neighbour_attribution_inference"],
          "S3 range")
    move, = [r for r in dynamic.iter_relocations() if r["r_offset"] == MOVE]
    check(move["r_info_type"] == 6 and node.get_section_by_name(".dynsym").get_symbol(
          move["r_info_sym"]).name == "memmove", "memmove import")
    elf, sym = select(objects)
    tab = elf.get_section_by_name(".symtab")
    sec = elf.get_section(sym["st_shndx"])
    body = sec.data()
    check(sec.name == ".text."+sym.name and sym["st_value"] == 0 and
          len(body) == sym["st_size"] == 255, "object extent")
    table = elf.get_section_by_name(".rela"+sec.name)
    check(table["sh_info"] == sym["st_shndx"], "RELA section")
    raw = read(va,len(body))
    masks, edges = [], []
    std, = [ELFFile(BytesIO(obj)) for name,obj in objects.items() if ".std-" in name]
    local = std.get_section_by_name(".symtab")
    for r, dest in zip(table.iter_relocations(),SLOTS,strict=True):
        off, kind, add = r["r_offset"], r["r_info_type"], r["r_addend"]
        s = tab.get_symbol(r["r_info_sym"])
        check(body[off:off+4] == bytes(4) and add == -4, "object field")
        destination(raw,va,off,dest)
        edge = dict(symbol=s.name.split(".llvm.")[0],destination=dest,operand=va+off,
                    target_field=raw[off:off+4].hex())
        if dest in GOT:
            addr, name = GOT[dest]
            check(kind == 9 and name in s.name, "GOT reference")
            edge["points_to"] = addr
        elif dest == MOVE:
            check(kind == 9 and s.name == "memmove","move")
        elif dest == RESUME:
            check(kind == 4 and s.name == "_Unwind_Resume" and body[off-1] == 0xe8,"PLT")
            edge.update(stub=stub.hex(),plt_slot=slot)
        else:
            check(kind == 2 and body[off-3:off] == bytes.fromhex("488d0d"), "Location PC32")
            locsym, = local.get_symbol_by_name(s.name)
            loc = std.get_section(locsym["st_shndx"])
            payload = loc.data()
            addr,n,line,col = LOC[dest]
            check(locsym["st_value"] == 0 and rel[dest] == addr and
                  payload == read(dest,24) == struct.pack("<QQII",0,n,line,col), "Location")
            pathref, = std.get_section_by_name(".rela"+loc.name).iter_relocations()
            check(pathref["r_info_type"] == 1 and pathref["r_offset"] == 0, "absolute path")
            source = local.get_symbol(pathref["r_info_sym"])
            start = source["st_value"] + pathref["r_addend"]
            path = std.get_section(source["st_shndx"]).data()[start:start+n]
            check(path == read(addr,n), "source path")
            edge.update(path=path.decode(),path_va=addr,location_hex=payload.hex())
        edges.append(edge)
        masks.append(dict(offset=off,width=4,kind=kind,addend=add))
    metrics = compare(body,raw,masks)
    check(metrics["relocation_qualified"], "mismatch")
    copies = twins(text,base,body,masks,frames)
    check(dict(start=va,slots=SLOTS) in copies,"FDE match")
    callers = incoming(text,base,va,frames)
    check([(r["caller"],r["site"]) for r in callers] ==
          [(0x141abd0,0x141abf8),(0x141c010,0x141c04c)],"incoming")
    record = dict(**frame,**metrics,**unwind(elf,sym,frame,data),name=sym.name,
                  source_offset=0,source_body_sha256=sha(body),target_body_sha256=sha(raw),
                  relocations=masks,edges=edges,callers=callers,masked_matches=copies)
    for field,dest in zip(masks,SLOTS,strict=True):
        off = field["offset"]
        bad = bytearray(raw)
        bad[off] ^= 1
        check(compare(body,bad,masks)["relocation_qualified"], "mask-only control")
        reject(destination,"redirected operand",bad,va,off,dest)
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
    gaps = []
    for obj in objects.values():
        other = ELFFile(BytesIO(obj))
        for item in other.get_section_by_name(".symtab").iter_symbols():
            if "SnapshotRoot" in item.name and "drop_in_place" in item.name and item["st_size"] > 100:
                start = 0x141c010 if "Option" in item.name else 0x141abd0
                candidate = other.get_section(item["st_shndx"]).data()
                gaps.append(dict(start=start,name=item.name,compiled=len(candidate),
                                 target=index[start]["end"]-start,compiled_sha256=sha(candidate)))
    gaps.sort(key=lambda g:g["start"])
    check([(g["compiled"],g["target"]) for g in gaps] == [(252,350),(268,366)],"caller controls")
    print(hex(va),metrics["raw_equal_bytes"],"/ 255 raw, 219 outside nine RELA, matched FDEs",len(copies))
    for gap in gaps:
        print(hex(gap["start"]),gap["compiled"],"compiled vs",gap["target"],"target, excluded")
    return [record],body,gaps


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        if r["start"] not in REGISTER:
            continue
        check(r["relocation_qualified"], "unqualified")
        if r["end"] <= r["start"]:
            raise ValueError("non-positive window length: %#x..%#x" % (r["start"], r["end"]))
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label="std BufWriter<blake3::Hasher> drop for recursive root leaves",
                            component="foundation", dependency="rust-std", target="node115", start=r["start"], end=r["end"],
                            target_body_sha256=r["target_body_sha256"],
                            source=dict(path=code, offset=r["source_offset"], length=r["bytes"],
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            source_kind="sysroot-crate rebuild",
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
    records, blob, gaps = analyze(data, objects)
    print("RE-001 #115",DIGEST,"two identical builds,",len(objects),"objects")
    print("bit flips, redirects, truncation, CFI and LSDA corruption rejected.")
    files = [HERE/"probe.rs",HELPERS,ROOT/"src/node115-db/src/snapshot_root.rs",HARNESS/"Cargo.lock",HARNESS/"Cargo.toml",LEDGER]
    doc = dict(target_sha256=DIGEST,cargo=CARGO,rustflags=FLAGS,rustc=RUST,compiler=version,builds=2,
               caller_mismatches=gaps,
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
        path = ROOT/"research/byte-windows/dep-rust-std.json"
        reg, shard = [json.loads(p.read_bytes()) for p in (root, path)]
        rows = reg["windows"][-len(REGISTER):]
        check([w["id"] for w in rows] == [WINDOW_PREFIX + format(a, "x") for a in REGISTER],
              "unexpected registration")
        check(str(path.relative_to(ROOT)) in reg["shards"], "missing shard")
        shard["windows"].extend(rows)
        del reg["windows"][-len(REGISTER):]
        for file, payload in ((root,reg),(path,shard)):
            file.write_text(json.dumps(payload, separators=(",", ":")) + "\n")
