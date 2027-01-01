"""RE-001 static node 115 comparison of the two walks inside a VecDeque clone."""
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
HARNESS = HERE.parent / "RE-008-alt-global-votes/harness"
LEDGER = HERE.parent / "RE-001-node115-fde-residual-ledger-s3/residual.tsv"
common = runpy.run_path(str(HELPERS))
sha, check, destination, incoming, twins, frame_at, compare, eh_frame_records = (
    common[k] for k in "sha check destination incoming twins frame_at compare eh_frame_records".split())
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-deque-row-try-fold-"
CARGO = "cargo +1.95.0 build --offline --locked --release -j4"
FLAGS = "-C save-temps -C symbol-mangling-version=v0"
RUST = ("rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes "
        "-Csymbol-mangling-version=v0 -Ccodegen-units=16 "
        "-Cllvm-args=-inline-threshold=400 -Clinker=true -Csave-temps -Clto=thin")
TRY, FOLD = 0x251a960, 0x2516380
REGISTER = [TRY]
ALLOC, COPY, LOCATION, PANIC, ERROR = 0x64df480, 0x64df508, 0x64411a8, 0x64df520, 0x64df498
GOT = {ALLOC: (0x6355830, "_rjem_malloc"), ERROR: (0x141e264, "handle_error"),
       PANIC: (0x1681da0, "panic_const_add_overflow")}


def build(deps, control=False):
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        flags = ["--cfg", "control"] if control else []
        subprocess.run(RUST.split()+flags+["-L", f"dependency={deps}", "--extern",
                       f"tikv_jemallocator={jem}", "probe.rs", "--out-dir", tmp], cwd=HERE, check=True)
        return {p.name: p.read_bytes() for p in Path(tmp).glob("probe.probe.*.rcgu.o")}


def select(objects, va):
    hits = []
    for blob in objects.values():
        elf = ELFFile(BytesIO(blob))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            kind = "Iterator8try_fold" if va == TRY else "Iterator4fold"
            if (sym["st_size"] and sym["st_info"]["type"] == "STT_FUNC"
                and all(s in sym.name for s in ("5alloc11collections9vec_deque4iter", "3Row",
                                                "9enumerate", "10write_iter", kind))
                and sym.name.index("vec_deque") < sym.name.index("4core")):
                hits.append((elf, sym))
    check(len(hits) == 1, "ambiguous symbol "+str([s["st_size"] for _, s in hits]))
    return hits[0]


def unwind(elf, sym, frame, data):
    tab = elf.get_section_by_name(".symtab")
    r, = [r for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
          if tab.get_symbol(r["r_info_sym"])["st_shndx"] == sym["st_shndx"]]
    check(r["r_info_type"] == 2 and r["r_addend"] == 0, "frame relocation")
    src = frame_at(elf.get_section_by_name(".eh_frame").data(), r["r_offset"]-8)
    dst = frame_at(data, frame["fde"])
    check(frame["lsda"] is None and src[12:17] == dst[12:17] == struct.pack("<IB", sym["st_size"], 0)
          and src[17:].rstrip(b"\0") == dst[17:].rstrip(b"\0"), "CFI")
    return dict(object_frame=src.hex(), target_frame=dst.hex())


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
    rel = {a:v for a, typ, v in struct.iter_unpack("<QQq", dynamic.data()) if typ == 8}
    check(all(rel[k] == v for k,(v,_) in GOT.items()), "GOT")
    memcpy, = [r for r in dynamic.iter_relocations() if r["r_offset"] == COPY]
    check(memcpy["r_info_type"] == 6 and node.get_section_by_name(".dynsym").get_symbol(
          memcpy["r_info_sym"]).name == "memcpy", "copy import")
    rows = {int(r["start_va"],16): r for r in csv.DictReader(LEDGER.open(),delimiter="\t")}
    records, blob = [], b""
    for va in (TRY, FOLD):
        elf, sym = select(objects, va)
        tab = elf.get_section_by_name(".symtab")
        sec = elf.get_section(sym["st_shndx"])
        frame, row = index[va], rows[va]
        body = sec.data()
        check(sec.name == ".text."+sym.name and sym["st_value"] == 0 and
              len(body) == sym["st_size"] == frame["end"]-va == int(row["end_va"],16)-va, "extent")
        check(row["same_neighbour_attribution_inference"] ==
              ("" if va == TRY else "dependency:rust-alloc"), "lane")
        raw = read(va,len(body))
        slots = [ALLOC,COPY]*2+[LOCATION,PANIC,ERROR]+([ERROR] if va == FOLD else [])
        table = elf.get_section_by_name(".rela"+sec.name)
        check(table["sh_info"] == sym["st_shndx"], "RELA target")
        masks, edges = [], []
        for r, dest in zip(table.iter_relocations(),slots,strict=True):
            s = tab.get_symbol(r["r_info_sym"])
            off, kind = r["r_offset"], r["r_info_type"]
            check(r["r_addend"] == -4 and body[off:off+4] == bytes(4), "object field")
            destination(raw,va,off,dest)
            edge = dict(operand=va+off, destination=dest, target_field=raw[off:off+4].hex(),
                        symbol=s.name.split(".llvm.")[0])
            if dest == LOCATION:
                check(kind == 2 and body[off-3:off] == bytes.fromhex("488d3d"), "Location PC32")
                # ThinLTO promotes the Location from a sibling codegen unit.
                found = []
                for source_object in objects.values():
                    owner = ELFFile(BytesIO(source_object))
                    symbols = owner.get_section_by_name(".symtab")
                    for item in symbols.get_symbol_by_name(s.name) or []:
                        if isinstance(item["st_shndx"], int):
                            found.append((owner, symbols, item))

                check(len(found) == 1, "Location definition")
                owner, local, s = found[0]
                loc = owner.get_section(s["st_shndx"])
                payload = loc.data()
                check(s["st_value"] == 0 and payload == read(dest,24) ==
                      struct.pack("<QQII",0,91,141,17), "Location")
                pathref, = owner.get_section_by_name(".rela"+loc.name).iter_relocations()
                check(pathref["r_info_type"] == 1 and pathref["r_offset"] == 0, "absolute path")
                source = local.get_symbol(pathref["r_info_sym"])
                start = source["st_value"]+pathref["r_addend"]
                path = owner.get_section(source["st_shndx"]).data()[start:start+91]
                check(rel[dest] == 0x4354fc and path == read(rel[dest],91)
                      and path.endswith(b"/core/src/iter/adapters/enumerate.rs"), "path")
                edge.update(path=path.decode(),path_va=rel[dest],location_hex=payload.hex())
            else:
                check(kind == 9 and body[off-2:off] == b"\xff\x15", "indirect call")
                if dest == COPY:
                    check(s.name == "memcpy", "copy")
                else:
                    check(s.name.endswith(GOT[dest][1]), "GOT symbol")
                    edge["points_to"] = rel[dest]
            edges.append(edge)
            masks.append(dict(offset=off,width=4,kind=kind,addend=-4))
        metrics = compare(body,raw,masks)
        check(metrics["relocation_qualified"],"object mismatch")
        callers = incoming(text,base,va,frames)
        check([(c["caller"],c["site"]) for c in callers] ==
              [(0x24f2b90,x) for x in ([0x24f2e26] if va == TRY else [0x24f2e79,0x24f2eaf])], "calls")
        copies = twins(text,base,body,masks,frames)
        check(len(copies) == 1, "unexpected twin")
        check(dict(start=va,slots=slots) in copies,"self match")
        record = dict(**frame,**metrics,**unwind(elf,sym,frame,data),name=sym.name,
                      source_offset=len(blob),source_body_sha256=sha(body),target_body_sha256=sha(raw),
                      relocations=masks,edges=edges,callers=callers,masked_fde_matches=copies)
        blob += body
        records.append(record)
        fields = {m["offset"]+i for m in masks for i in range(4)}
        for pos in range(len(raw)):
            bad = bytearray(raw)
            bad[pos] ^= 1
            check(compare(body,bad,masks)["relocation_qualified"] == (pos in fields), "bit control")
        for m,dest in zip(masks,slots,strict=True):
            off = m["offset"]
            bad = bytearray(raw)
            bad[off] ^= 1
            reject(destination,"redirected operand",bad,va,off,dest)
        try:
            compare(body[:-1],raw,masks)
        except ValueError:
            pass
        else:
            raise ValueError("truncation")
        damaged = bytearray(data)
        damaged[frame["fde"]+17] ^= 1
        reject(unwind,"CFI",elf,sym,frame,damaged)
        print(hex(va), metrics["raw_equal_bytes"], "/", len(body), "raw,",
              len(body)-len(fields), "outside",len(masks),"RELA, matched FDEs",len(copies))
    return records,blob


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        if r["start"] not in REGISTER:
            continue
        check(r["relocation_qualified"], "unqualified")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label="alloc VecDeque Iter::try_fold in clone of 48-byte rows with a vector of 8-byte elements",
                            component="foundation", dependency="rust-alloc", target="node115", start=r["start"], end=r["end"],
                            target_body_sha256=r["target_body_sha256"],
                            source=dict(path=code, offset=r["source_offset"], length=r["bytes"],
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            source_kind="sysroot-crate rebuild",
                            boundary_basis="Complete #115 FDE and rustc STT_FUNC with corresponding CFI",
                            evidence=evidence,
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    check(windows or not records, "no registered record")
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/deque-row-clone-deps")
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
    elf, sym = select(build(lib,True),TRY)
    negative = elf.get_section(sym["st_shndx"]).data()
    check(len(negative) == 807,"control length")
    print("RE-001 #115",DIGEST,"two identical builds,",len(objects),"objects")
    print("bit flips, redirects, truncation and CFI rejected. Without Vec bound:",len(negative),"bytes")
    files = [HERE/"probe.rs",HELPERS,HARNESS/"Cargo.lock",HARNESS/"Cargo.toml",LEDGER]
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
        path = ROOT/"research/byte-windows/dep-rust-alloc-02.json"
        reg, shard = [json.loads(p.read_bytes()) for p in (root, path)]
        rows = reg["windows"][-len(REGISTER):]
        check([w["id"] for w in rows] == [WINDOW_PREFIX + format(a, "x") for a in REGISTER],
              "unexpected registration")
        check(str(path.relative_to(ROOT)) in reg["shards"], "missing shard")
        shard["windows"].extend(rows)
        del reg["windows"][-len(REGISTER):]
        for file, payload in ((root,reg),(path,shard)):
            file.write_text(json.dumps(payload, separators=(",", ":")) + "\n")
