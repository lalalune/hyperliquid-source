"""RE-008 / #3926. Compare the server's Links destructor without executing code."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import fde_extents

WINDOW_PREFIX = "node115-re008-server-links-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Start, exclusive end, plain sender drop, enclosing server extent and call sites.
COPIES = (
    (0x2a93f30, 0x2a93fce, 0x2a93300, 0x2af0660, 0x2af45e1, (0x2af403c, 0x2af4353)),
    (0x2c82ab0, 0x2c82b4e, 0x2c82250, 0x2cbbbe0, 0x2cbfc3f, (0x2cbf6b7, 0x2cbf9d6)),
)
HARNESS = HERE.parent / "RE-008-node115-consensus-links-drop-bytes"
WORK = ROOT / "work"
GOT = {0x64e71f0: 0x5a8bb00, 0x64e4ca8: 0x5a8c0f0, 0x64df4c0: 0x1680cab}
SITES = {
    8: ("chan..Tx", 0x2cdb850),
    0x1a: ("drop_slow", 0x64e71f0),
    0x2e: ("drop_slow", 0x64e4ca8),
    0x41: ("links_up..Counted", 0x2a93300),
    0x60: ("drop_slow", 0x64e71f0),
    0x74: ("drop_slow", 0x64e4ca8),
    0x80: ("links_up..Counted", 0x2a93300),
    0x88: ("_Unwind_Resume", 0x63f0a50),
    **{i: ("panic_in_cleanup", 0x64df4c0) for i in (0x8e, 0x94, 0x9a)},
}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(deps, limit):
    with tempfile.TemporaryDirectory(dir=WORK) as out:
        cmd = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3",
               f"-Cllvm-args=-import-instr-limit={limit}", "-Coverflow-checks=yes",
               "-Crelocation-model=pie", "--crate-name=probe", "--emit=obj",
               "-Clto=thin", "-Ccodegen-units=16"]
        for lib in ("tikv_jemallocator", "links_up", "tokio"):
            path, = sorted(deps.glob(f"lib{lib}-*.rlib"))
            cmd.extend(["--extern", f"{lib}={path}"])
        subprocess.run([*cmd, f"-Ldependency={deps}", "--out-dir", out, HERE/"probe.rs"], check=True)
        objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(Path(out).glob("probe.probe.*.o"))]
    funcs = {s.name: (o, s) for o in objects for s in o.get_section_by_name(".symtab").iter_symbols()
             if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]}
    name, = [n for n in funcs if "drop_in_place$LT$links_up..Links$GT$" in n]
    obj, sym = funcs[name]
    section = obj.get_section(sym["st_shndx"])
    check(section.name == ".text."+name and sym["st_value"] == 0
          and sym["st_size"] == section["sh_size"], "symbol span")
    rel = obj.get_section_by_name(".rela"+section.name)
    rows = {}
    for r in rel.iter_relocations():
        symbol = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
        target = symbol.name or obj.get_section(symbol["st_shndx"]).name.removeprefix(".text.")
        off = r["r_offset"]
        check(off not in rows, "duplicate relocation")
        rows[off] = dict(offset=off, type=r["r_info_type"], addend=r["r_addend"],
                         width=4, symbol=target)
        if target in funcs:
            rows[off]["helper_bytes"] = funcs[target][1]["st_size"]
    print(f"import limit {limit}, size {sym['st_size']}, sha256 {sha(section.data())}")
    return section.data(), name, rows, obj


def frame_records(obj, name):
    rel = obj.get_section_by_name(".rela.eh_frame")
    tab = obj.get_section(rel["sh_link"])
    links = {}
    for r in rel.iter_relocations():
        sym = tab.get_symbol(r["r_info_sym"])
        if r["r_info_type"] == 2 and r["r_addend"] == 0:
            links[r["r_offset"]] = sym.name or obj.get_section(sym["st_shndx"]).name
    pc, = [i for i, symbol in links.items() if symbol == ".text." + name]
    data = obj.get_section_by_name(".eh_frame").data()
    cie = pc - 4 - struct.unpack_from("<I", data, pc - 4)[0]
    check(links[cie+19] == "DW.ref.rust_eh_personality"
          and links[pc+9] == ".gcc_except_table." + name, "unwind associations")
    size = struct.unpack_from("<I", data, pc-8)[0] + 4
    return (data[cie:cie+32], data[pc-8:pc-8+size],
            obj.get_section_by_name(links[pc+9]).data())


def destination(code, base, i):
    return base + i + 4 + struct.unpack_from("<i", code, i)[0]


def compare(body, target, rows, va, sites):
    if len(body) != len(target):
        return False
    return (byte_progress.compare(body, target, rows.values())["relocation_qualified"]
            and all(destination(target, va, i) == dest for i, (_, dest) in sites.items()))


def run(write):
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "wrong binary")
    print("RE-008 #115", SHA)
    elf = ELFFile(io.BytesIO(data))
    def read(a, n):
        start, = elf.address_offsets(a, n)
        return data[start:start+n]

    _, fdes = fde_extents.eh_frame_records(data)
    bounds = {f["start"]: f["end"] for f in fdes}
    locations = {0x2af0660: (0x2af22b9, 0x64482c8, 0x530),
                 0x2cbbbe0: (0x2cbd98c, 0x644e4d0, 0x540)}
    bindings = GOT.copy()
    for _, slot, _ in locations.values():
        bindings[slot] = 0x432bae
    check(read(0x432bae, 28) == b"node/src/consensus/server.rs", "source path")
    check({a:v for a,t,v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if a in bindings and t == 8} == bindings, "relative bindings")
    plt = read(0x63f0a50, 6)
    jump = destination(plt, 0x63f0a50, 2)
    rel = elf.get_section_by_name(".rela.plt")
    unwind, = [r for r in rel.iter_relocations() if r["r_offset"] == jump]
    check(plt[:2] == b"\xff\x25" and unwind["r_info_type"] == 7 and
          elf.get_section(rel["sh_link"]).get_symbol(unwind["r_info_sym"]).name == "_Unwind_Resume",
          "unwind PLT")
    cache = WORK / "link-deps"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline",
                    "--manifest-path", HARNESS/"Cargo.toml", "-j", "5", "--target-dir", cache], check=True)
    deps = cache/"release/deps"
    body, name, relocs, obj = build(deps, 10)
    repeat, name2, relocs2, obj2 = build(deps, 10)
    frames = frame_records(obj, name)
    check((body, name, relocs, frames) == (repeat, name2, relocs2, frame_records(obj2, name2)),
          "second build")
    control, _, _, _ = build(deps, 15)
    check(len(control) == 194 and len(body) == 158, "import control")
    records = []
    for va, end, plain, caller, stop, calls in COPIES:
        fde, = [f for f in fdes if f["start"] == va]
        check(fde["end"] == end and bounds[caller] == stop, "target/caller extents")
        loc, slot, stack = locations[caller]
        lea = read(loc, 7)
        check(caller <= loc < stop-6 and lea[:3] == bytes.fromhex("488d0d") and
              destination(lea, loc, 3) == slot and
              struct.unpack("<QII", read(slot+8, 16)) == (28, 217, 45), "server Location")
        print(hex(loc), lea.hex(), hex(slot), "node/src/consensus/server.rs:217:45")
        args = (bytes.fromhex("488dbc24") + struct.pack("<I", stack),
                bytes.fromhex("488dbb200c0000"))
        for pc, arg in zip(calls, args, strict=True):
            check(read(pc-len(arg), len(arg)) == arg, "server drop argument")
            code = read(pc, 5)
            check(caller <= pc < stop-4 and code[0] == 0xe8 and destination(code, pc, 1) == va,
                  "caller edge")
            print(hex(pc), arg.hex(), code.hex(), "->", hex(va))
        sites = dict(SITES)
        for i in (0x41, 0x80):
            sites[i] = ("links_up..Counted", plain)
        rows = {k: v.copy() for k, v in relocs.items()}
        record = audit(body, name, rows, frames, read, bounds, fde, va, end, sites)
        records.append(dict(record, caller=caller, call_sites=calls))
    other = 0x2a95480
    decoy = read(other, len(body))
    check(bounds[other] == other+len(body) and
          byte_progress.compare(body, decoy, relocs.values())["relocation_qualified"]
          and destination(decoy, other, 8) == 0x2cdb600
          and not compare(body, decoy, relocs, other, SITES), "wrong sender accepted")
    print("rejected 0x2a95480 despite matching non-relocation bytes, Tx -> 0x2cdb600")
    report = json.dumps(dict(target_sha256=SHA, records=records), indent=2)+"\n"
    for p, raw in [(HERE/"bodies.bin",body), (HERE/"census.json",report.encode())]:
        if write:
            p.write_bytes(raw)
        check(p.read_bytes() == raw, p.name)


def audit(body, name, rows, frames, read, bounds, fde, va, end, sites):
    src_cie, src_fde, lsda = frames
    target = read(va, end-va)
    check(bounds[0x2cdb850] == 0x2cdb850 + 581 and
          read(0x2cdb85e, 8) == bytes.fromhex("f049ff8ec8010000") and
          read(0x2cdb89a, 7) == bytes.fromhex("f0480981100400"), "Tx count and close bit")
    check(rows.keys() == sites.keys() and compare(body, target, rows, va, sites), "builder or call mismatch")
    for i, (stem, addr) in sites.items():
        row = rows[i]
        opcode = b"\xff\x15" if addr in GOT else b"\xe9" if i == 0x41 else b"\xe8"
        check(stem in row["symbol"] and row["type"] == (9 if addr in GOT else 4)
              and row["addend"] == -4 and body[i-len(opcode):i] == opcode and
              body[i:i+4] == bytes(4), "RELA operand")
        row["endpoint"] = hex(addr)
        if addr in GOT:
            row["resolved"] = hex(GOT[addr])
        if addr in bounds:
            row["target_helper_bytes"] = bounds[addr] - addr
        print(hex(i), stem, hex(addr), row.get("resolved", "direct"))
    check(rows[0x1a]["symbol"] != rows[0x2e]["symbol"] and
          all(rows[a]["symbol"] == rows[b]["symbol"] for a,b in
              [(0x1a,0x60), (0x2e,0x74), (0x41,0x80)]), "cleanup target pairs")
    cie = read(fde["cie"], 32)
    dest = read(fde["fde"], 48)
    check(cie[:19]+cie[23:] == src_cie[:19]+src_cie[23:], "CIE except personality")
    check(dest[:4] == (44).to_bytes(4, "little") and src_fde[12:17] == dest[12:17]
          and src_fde[21:] == dest[21:]+bytes(4), "FDE range and CFI")
    print("CFI", hex(fde["fde"]), dest[21:].hex())
    check(len(lsda) == 48 and read(fde["lsda"], len(lsda)) == lsda, "LSDA")
    stats = byte_progress.compare(body, target, rows.values())
    print("LSDA", hex(fde["lsda"]), lsda.hex())
    print(stats)
    for i in range(len(body)):
        bad = bytearray(target)
        bad[i] ^= 1
        check(not compare(body, bad, rows, va, sites), "mutation accepted")
    check(not compare(body, target[:-1], rows, va, sites) and not compare(body, target+b"\xcc", rows, va, sites), "extent")
    print("PASS, rejected both length controls and 158 single-byte mutations")
    return dict(start=va, end=end, fde=fde, source_offset=0, symbol=name,
                  source_body_sha256=sha(body), target_body_sha256=sha(target), cfi_hex=dest[21:].hex(),
                  lsda_hex=lsda.hex(),
                  comparison=stats, relocations=list(rows.values()))


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base+"/bodies.bin", base+"/census.json"
    windows = []
    for i, record in enumerate(records):
        va, end = record["start"], record["end"]
        windows.append(dict(
            id=WINDOW_PREFIX+format(va, "x"), component="consensus", target="node115",
            label=f"Server Links drop with outlined numbered sender release, twin {hex(va)}",
            start=va, end=end, target_body_sha256=record["target_body_sha256"],
            source=dict(path=path, encoding="binary", offset=0, length=end-va,
                        body_sha256=bodies_sha),
            source_kind="first-party Rust drop glue (rustc 1.95.0 ThinLTO, tokio 1.53.1)",
            boundary_basis="Whole #115 .text FDE, two consensus server calls and full drop_in_place STT_FUNC",
            evidence=report, relocations=dict(path=report, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path:bodies_sha, report:census_sha})


if __name__ == "__main__":
    run(sys.argv[1:] == ["--write"])
