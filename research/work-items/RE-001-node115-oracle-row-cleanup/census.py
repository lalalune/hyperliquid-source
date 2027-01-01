"""RE-001 #3906. Oracle row slice cleanup. MIT."""
from pathlib import Path
import importlib.util
import json
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.parent/"RE-001-node115-l1map-vote-order/census.py"
spec = importlib.util.spec_from_file_location("entry_order", PRIOR)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
c, require = v.c, v.require
WINDOW_PREFIX = "node115-foundation-oracle-row-cleanup-"
SLICE, PAIR, NEXT = 0x4532720, 0x4531d90, 0x3904b80
FIELDS = [(194, 9, -4, "_rjem_sdallocx", 0x64df4a0),
          (231, 4, -4, "10dying_next", NEXT),
          (285, 4, -4, "ReferenceOracleKey", PAIR),
          (298, 4, -4, "_Unwind_Resume", 0x63f0a50),
          (304, 9, -4, "panic_in_cleanup", 0x64df4c0)]


def build(d, limit):
    args = v.RUST + ["--crate-name=entry", HERE/"cleanup.rs", "--crate-type=cdylib",
                     "-Clto=thin", "-Ccodegen-units=16", "-Csave-temps",
                     "-Clink-arg=-Wl,--unresolved-symbols=ignore-all",
                     f"-Cllvm-args=-import-instr-limit={limit}", "-o", "libentry.so"]
    subprocess.run(args, cwd=d, check=True)
    found = {}
    for obj in sorted(d.glob("libentry.entry.*rcgu.o")):
        with obj.open("rb") as f:
            elf = c.ELFFile(f)
            tab = elf.get_section_by_name(".symtab")
            for sym in tab.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                if "ReferenceOracleKey" in sym.name or "dying_next" in sym.name:
                    found[sym.name] = c.read_symbol(elf, tab, sym)
    func, = [obj for name, obj in found.items() if "drop_in_place$LT$$u5b$$LP$" in name]
    if limit != 45:
        return func
    return func, found[func[2][1][3]], found[func[2][2][3]]


def frame(im, row, cie, fde, table):
    return v.entry_frame(im, row, cie, fde, table, ("ff9b1501", 28, 84))


def xrefs(im, rows):
    edges = {}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start, end, sites in [(0x3cd31a0, 0x3cd354c, [0x3cd33a0, 0x3cd33ab, 0x3cd34dc]),
                              (0x30302e0, 0x30305e4, [0x3030350, 0x303035b, 0x303057f])]:
        require(rows[start]["end"] == end, "caller extent")
        p = im.offset(start)
        ins = {i.address: i for i in cs.disasm(im.blob[p:p+end-start], start)}
        require(sum(i.size for i in ins.values()) == end-start, "decode")
        require([a for a,i in ins.items() if i.mnemonic == "call" and i.op_str == hex(SLICE)] == sites,
                "slice edges")
        edges[hex(start)] = {hex(a): ins[a].bytes.hex() for a in sites}
    with (ROOT/"artifacts/node/115/hl-node").open("rb") as f:
        elf = c.ELFFile(f)
        rels = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8}
        require(all(rels[k] == c.RELATIVE[k] for k in [0x64df4a0, 0x64df4c0, 0x64efa28]), "slots")
        p = im.offset(0x63f0a50)
        stub = im.blob[p:p+6]
        require(stub[:2] == b"\xff\x25" and 0x63f0a56+struct.unpack_from("<i", stub, 2)[0] == 0x64ee178,
                "resume thunk")
        r, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64ee178]
        require(r["r_info_type"] == 7 and elf.get_section_by_name(".dynsym").get_symbol(
                r["r_info_sym"]).name == "_Unwind_Resume", "resume")
    print("callers", edges)
    return edges


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, body = path+"/census.json", path+"/bodies.bin"
    row, = records
    require((row["start"], row["end"]) == (SLICE, SLICE+308), "range")
    require(row.get("source_offset", 0) == 0, "source offset")
    window = dict(id=WINDOW_PREFIX+"4532720", target="node115", component="foundation",
                  dependency="rust-core", label="drop_in_place of reference oracle row slice, nested L1Map layout",
                  start=SLICE, end=SLICE+308, target_body_sha256=row["target_body_sha256"],
                  source_kind="Rust 1.95.0 core::ptr::drop_in_place with reference oracle key and layout model",
                  source=dict(path=body, offset=0, length=308, encoding="binary",
                              body_sha256=row["source_body_sha256"]),
                  boundary_basis="Complete #115 FDE, six direct calls, STT_FUNC and LSDA comparison",
                  evidence=evidence, relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={body: bodies_sha, evidence: census_sha})


def main():
    im = c.load_image(expected=c.TARGET)
    print("RE-001 #3906 node115", c.TARGET, "capstone", capstone.__version__)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    for path in [HERE/"cleanup.rs", HERE.parent/"RE-007-risk-oracle-tree-search/search.rs",
                 ROOT/"src/node115-base/src/l1_map.rs", PRIOR, v.ring.COMMON]:
        print(path.relative_to(ROOT), c.digest(path.read_bytes()))
    rows = {r["start"]: r for r in c.eh_frame_records(im.blob)[1]}
    edges = xrefs(im, rows)
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        d = Path(tmp)
        subprocess.run(v.RUST+["--test", HERE/"cleanup.rs", "-o", d/"tests"], check=True)
        subprocess.run([d/"tests", "--test-threads=1"], check=True)
        for sub in ("a", "b", "control"):
            (d/sub).mkdir()
        first = build(d/"a", 45)
        require(first == build(d/"b", 45), "clean rebuild")
        func, it, pair = first
        record = v.compare_body(im, rows, SLICE, func, FIELDS, frame)
        record["source_offset"] = 0
        c.FIELDS[PAIR] = [(99, 9, "_rjem_sdallocx", 0x64df4a0), (151, 4, it[0], NEXT)]
        pair_check = c.check(im, rows, PAIR, pair)
        helpers = []
        for addr, obj in [(NEXT, it), (PAIR, pair)]:
            size = rows[addr]["end"] - addr
            p = im.offset(addr)
            target = im.blob[p:p+size]
            skip = {j for off, *_ in obj[2] for j in range(off, off+4)}
            mismatch = sum(i not in skip and x != y for i, (x, y) in enumerate(zip(target, obj[1])))
            print("helper", hex(addr), len(obj[1]), size, "outside differences", mismatch)
            helpers.append(dict(row=rows[addr], symbol=obj[0], source=obj[1].hex(), target=target.hex(),
                                ops=obj[2], differences=mismatch))
        alt = build(d/"control", 80)
        print("limit 80", len(alt[1]))
        require(len(alt[1]) != 308, "import control")
    doc = dict(target_sha256=c.TARGET, records=[record], callers=edges, helpers=helpers, pair_check=pair_check,
               control=dict(source=alt[1].hex(), ops=alt[2]))
    for path, data in [(HERE/"bodies.bin", func[1]), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--save"]:
            path.write_bytes(data)
        require(path.read_bytes() == data, "archive "+path.name)


if __name__ == "__main__":
    main()
