"""#3906. Compare three small vote destructors in two thin-LTO builds."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys

import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
PROBE = PACKET.parent / "RE-001-node115-alt-vote-maps"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-foundation-vote-child-"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import eh_frame_records

RESUME = (4, "_Unwind_Resume", 0x63f0a50)
PANIC = (9, "panic_in_cleanup", 0x64df4c0)
# start: end, caller, call, CGU, type markers, relocation expectation
CASES = {
    0x1c56860: (0x1c568b3, 0x1c5ad50, 0x1c5adb3, "00",
                ("6option6OptionI", "ValidatorL1VoteAction"),
                [(4, "ValidatorL1VoteAction", 0x1c5f5f0),
                 (4, "4Vote", 0x1c5e710), (4, "4Vote", 0x1c5e710), RESUME, PANIC]),
    0x1c58bf0: (0x1c58c46, 0x1c5c510, 0x1c5c575, "00",
                ("6option6OptionI", "VoteGlobalAction"),
                [(4, "VoteGlobalAction", 0x1c5df90),
                 (4, "5L1Map", 0x1c55430), (4, "5L1Map", 0x1c55430), RESUME, PANIC]),
    0x24b0830: (0x24b087f, 0x24b47e0, 0x24b49bf, "01",
                ("14UnvalidatedMap", "8PerpCoin", "38UnvalidatedReferenceOracleConfigChange"),
                [(4, "8BTreeMap", 0x247ec90), (4, "8VecDeque", 0x24fccd0),
                 (9, "_rjem_sdallocx", 0x64df4a0)]),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def i32(data, at):
    return struct.unpack_from("<i", data, at)[0]


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for n, (row, start) in enumerate(zip(records, CASES, strict=True)):
        end = CASES[start][0]
        assert row["start"] == start and row["end"] == end
        windows.append(dict(id=WINDOW_PREFIX + f"{start:x}", start=start, end=end,
            label=f"core::ptr::drop_in_place vote layout {row['model']} ({start:#x})",
            component="foundation", target="node115", dependency="rust-core",
            target_body_sha256=row["target_body_sha256"], evidence=info,
            source=dict(path=body, encoding="binary", offset=row["source_offset"],
                        length=end-start, body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 ThinLTO vote-maps-probe, layout representatives",
            boundary_basis="Whole node #115 .text FDE with direct caller and checked unwind program",
            relocations=dict(path=info, pointer=["records", n, "relocations"])))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=windows)


def extract(directory, start, image, frame):
    end, _, _, unit, tags, _ = CASES[start]
    path, = (directory / "release/deps").glob(f"vote_maps_probe-*.vote_maps-*.vote_maps.*-cgu.{unit}.rcgu.o.rcgu.o")
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    symbols = obj.get_section_by_name(".symtab")
    sym, = [s for s in symbols.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
            and s["st_size"] == end-start and "13drop_in_place" in s.name
            and all(t in s.name for t in tags)]
    code = obj.get_section(sym["st_shndx"])
    assert sym["st_value"] == 0 and code.data_size == end-start

    def name(r):
        s = symbols.get_symbol(r["r_info_sym"])
        return s.name or obj.get_section(s["st_shndx"]).name

    fields = [(r["r_offset"], r["r_info_type"], r["r_addend"], name(r))
              for r in obj.get_section_by_name(".rela"+code.name).iter_relocations()]
    refs = {r["r_offset"]: r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()}
    pos, = [p-8 for p, r in refs.items() if name(r) == code.name]
    f = obj.get_section_by_name(".eh_frame").data()
    pc = refs[pos+8]
    assert (pc["r_info_type"], pc["r_addend"]) == (2, 0)
    t = frame["fde"]
    assert f[pos+12:pos+17] == image[t+12:t+17]
    table = obj.get_section_by_name(".gcc_except_table."+sym.name)
    assert bool(table) == bool(frame["lsda"])
    if table:
        r = refs[pos+17]
        assert (name(r), r["r_info_type"], r["r_addend"]) == (table.name, 2, 0)
        assert table.data_size == 28 and image[frame["lsda"]:frame["lsda"]+28] == table.data()
    skip = 21 if table else 17
    cfi = f[pos+skip:pos+4+i32(f, pos)]
    actual = image[t+skip:t+4+i32(image, t)]
    assert cfi == actual, (cfi.hex(), actual.hex())
    return sym.name, code.data(), fields, cfi.hex(), actual.hex(), table.data().hex() if table else ""


def dispatch(directory, image, frames):
    path, = (directory / "release/deps").glob("vote_maps_probe-*.vote_maps-*.vote_maps.*-cgu.00.rcgu.o.rcgu.o")
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    symbols = obj.get_section_by_name(".symtab")
    sym, = [s for s in symbols.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
            and s["st_size"] == 779 and "13drop_in_place" in s.name and "16VoteGlobalAction" in s.name]
    section = obj.get_section(sym["st_shndx"])
    code = section.data()
    start = 0x24b47e0
    target = image[start-4096:frames[start]["end"]-4096]
    assert len(code) == 779 and len(target) == 793 and code[:26] == target[:26]
    table = start+37+i32(target, 33)
    assert table == 0x5ee708
    group = [table+i32(image, table+4*i)-start for i in range(110)]
    compiled = []
    for i, rel in enumerate(obj.get_section_by_name(".rela.rodata."+sym.name).iter_relocations()):
        s = symbols.get_symbol(rel["r_info_sym"])
        assert s["st_shndx"] == sym["st_shndx"] and rel["r_info_type"] == 2 and rel["r_offset"] == 4*i
        compiled.append(rel["r_addend"]-4*i)
    assert len(set(compiled)) == len(set(group)) == 30
    assert [compiled.index(x) for x in compiled] == [group.index(x) for x in group]
    assert all(0 <= i < 779 for i in compiled) and all(0 <= i < 793 for i in group)
    assert start + group[89] == 0x24b4995
    assert target[0x1db:0x1df] == bytes.fromhex("4883c738")
    print("Key 0x24b47e0, unmatched", sha(code), 779, sha(target), 793, flush=True)
    for n in (89, 94, 80):
        print("index", n, "source", hex(compiled[n]), code[compiled[n]:compiled[n]+48].hex(),
              "node", hex(start+group[n]), target[group[n]:group[n]+48].hex(), flush=True)
    print("Same 110 labels in 30 groups. Entry offset differences", sorted(set(t-c for t, c in zip(group, compiled))), flush=True)
    return code, compiled


def main():
    assert __debug__ and Path.cwd() == ROOT
    image = Path("artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == SHA
    print("RE-001 #3906 #115", SHA, "pyelftools", elftools.__version__, "Python", sys.version.split()[0], flush=True)
    print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip(), flush=True)
    for path in [PROBE/"Cargo.lock", PROBE/"Cargo.toml", PROBE/"src/lib.rs", PROBE/"src/l1_map.rs",
                 PROBE.parent/"RE-001-node115-alt-vote-ordering/src/action.rs"]:
        print(path, sha(path.read_bytes()), flush=True)
    elf = ELFFile(io.BytesIO(image))
    text = elf.get_section_by_name(".text")
    assert text["sh_addr"] - text["sh_offset"] == 4096
    frames = {f["start"]: f for f in eh_frame_records(image)[1]}
    relative = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8}
    assert relative[0x64df4c0] == 0x1680cab and relative[0x64df4a0] == 0x635de30
    plt = RESUME[2]
    assert image[plt-4096:plt-4094] == b"\xff\x25"
    resume, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations()
               if r["r_offset"] == plt+6+i32(image, plt-4094)]
    assert resume["r_info_type"] == 7
    assert elf.get_section_by_name(".dynsym").get_symbol(resume["r_info_sym"]).name == RESUME[1]
    assert dispatch(Path(sys.argv[1]), image, frames) == dispatch(Path(sys.argv[2]), image, frames)
    bodies, records = b"", []
    for start, (end, caller, call, unit, tags, edges) in CASES.items():
        assert text["sh_addr"] <= start < end <= text["sh_addr"]+text.data_size
        frame = frames[start]
        assert frame["end"] == end and caller <= call <= frames[caller]["end"]-5
        assert image[call-4096] == 232 and call+5+i32(image, call-4095) == start
        print(f"{caller:#x} at {call:#x} -> {start:#x}..{end:#x}", frame, flush=True)
        a, b = (extract(Path(d), start, image, frame) for d in sys.argv[1:3])
        assert a == b
        name, code, fields, cfi, target_cfi, table = a
        target = image[start-4096:end-4096]
        rels, refs = [], []
        print("Two equal builds", sha(code), name, flush=True)
        print("source CFI", cfi, "target CFI", target_cfi, "LSDA", table or "absent", flush=True)
        for (off, kind, add, symbol), (k, token, dest) in zip(fields, edges, strict=True):
            assert kind == k and add == -4 and token in symbol
            resolved = relative[dest] if k == 9 else dest
            assert resolved in frames or resolved == plt
            print(f"+{off:#x} kind {k} -4 {symbol} -> {dest:#x} resolves {resolved:#x}", flush=True)
            rels.append(dict(offset=off, width=4, kind=k, addend=add))
            refs.append(dict(symbol=symbol, destination=dest, resolved=resolved))
        if table:
            assert refs[1] == refs[2]

        def matches(data):
            return (len(data) == len(code) and compare(code, data, rels)["relocation_qualified"]
                    and all(start+o-add+i32(data, o) == ref["destination"]
                            for (o, _, add, _), ref in zip(fields, refs, strict=True)))

        assert matches(target) and not matches(target[:-1]) and not matches(target+b"\0")
        for i in range(8*len(code)):
            bad = bytearray(target)
            bad[i//8] ^= 1 << (i%8)
            assert not matches(bad)
        stats = compare(code, target, rels)
        print("Rejected length +/-1 and", 8*len(code), "single-bit mutations", stats, flush=True)
        records.append(dict(start=start, end=end, caller=caller, call=call, frame=frame,
                            model=tags[1], symbol=name, unit=unit, source_offset=len(bodies),
                            source_body_sha256=sha(code), target_body_sha256=sha(target),
                            relocations=rels, references=refs, source_cfi=cfi, target_cfi=target_cfi,
                            lsda=table, comparison=stats))
        bodies += code
    info = json.dumps(dict(target_sha256=SHA, records=records), indent=2)+"\n"
    for name, data in [("census.json", info.encode()), ("bodies.bin", bodies)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(data)
        assert (PACKET/name).read_bytes() == data
        print(name, sha(data), flush=True)


if __name__ == "__main__":
    main()
