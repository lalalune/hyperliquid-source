"""Compare the #115 vote value drop and its nested deque cleanup."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys

import elftools
from elftools.elf.elffile import ELFFile


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-foundation-vote-value-"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import eh_frame_records

FREE, PANIC, RESUME = 0x64df4a0, 0x64df4c0, 0x63f0a50
ROOT_DROP = 0x1c5e710
# CGU, size, symbol marker and expected destinations in relocation order.
CASES = {
    ROOT_DROP: (4, 342, "6Record", [FREE, 0x2478840, 0x24af0b0, 0x24af0b0,
        FREE, 0x2474d20, FREE, 0x24af0b0, FREE, PANIC, 0x1c5e4a0, RESUME, PANIC]),
    0x1c5e4a0: (4, 39, "5L1MapAhj14_y", [0x2474d20, FREE]),
    0x24af0b0: (2, 180, "13drop_in_placeSTu", [FREE, 0x247cd40, 0x24fd080,
        FREE, 0x24aeae0, RESUME, PANIC]),
    0x24aeae0: (2, 108, "13drop_in_placeTu", [0x247cd40, 0x24fd080, FREE, FREE, RESUME]),
    0x24fd080: (2, 262, "8VecDequeTu", [0x24ae390]*3 + [PANIC, 0x24ae390,
        0x24b3340, RESUME, PANIC, PANIC]),
    0x24b3340: (2, 100, "7Dropper", [0x24ae390, 0x24ae390, RESUME, PANIC]),
    0x24ae390: (2, 158, "13drop_in_placeTu", [0x24726c0, FREE, 0x24726c0,
        FREE, 0x24aa710, RESUME, PANIC]),
    0x24aa710: (2, 43, "5L1MapAhj14_u", [0x24726c0, FREE]),
}
LEAVES = {FREE: "_rjem_sdallocx", PANIC: "panic_in_cleanup", RESUME: "_Unwind_Resume",
          0x2478840: "5Inner", 0x247cd40: "4Pair", 0x2474d20: "Ahj14_y", 0x24726c0: "Ahj14_u"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def i32(b, offset):
    return struct.unpack_from("<i", b, offset)[0]


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    row = records[0]
    assert row["start"] == ROOT_DROP and row["end"] == ROOT_DROP + 342
    window = dict(id=WINDOW_PREFIX + "1c5e710", start=ROOT_DROP, end=row["end"],
        label="core::ptr::drop_in_place<128-byte vote value> nested map layout (0x1c5e710)",
        dependency="rust-core", component="foundation", target="node115",
        target_body_sha256=row["target_body_sha256"], evidence=info,
        source=dict(path=body, encoding="binary", offset=0, length=342,
                    body_sha256=row["source_body_sha256"]),
        source_kind="node115-base L1Map with stand-in types, rustc 1.95.0 ThinLTO",
        boundary_basis="Complete #115 .text FDE with caller, cleanup and LSDA checks",
        relocations=dict(path=info, pointer=["records", 0, "relocations"]))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=[window])


def name(obj, r):
    s = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
    return s.name or obj.get_section(s["st_shndx"]).name


def unwind(obj, sym, sec, image, frame):
    f = obj.get_section_by_name(".eh_frame").data()
    refs = {r["r_offset"]: r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()}
    pos, = [p-8 for p, r in refs.items() if name(obj, r) == sec.name]
    t = frame["fde"]
    assert f[pos+12:pos+17] == image[t+12:t+17]
    table = obj.get_section_by_name(".gcc_except_table."+sym.name)
    entries = [(8, sec.name)]
    lsda = b""
    if table is not None:
        at = frame["lsda"]
        lsda = table.data()
        assert f[pos+16] == 4 and lsda and image[at:at+len(lsda)] == lsda
        entries.append((17, table.name))
    else:
        assert f[pos+16] == 0 and not frame.get("lsda")
    for offset, label in entries:
        r = refs[pos+offset]
        assert (name(obj, r), r["r_info_type"], r["r_addend"]) == (label, 2, 0)
    skip = 17 + f[pos+16]
    cfi = f[pos+skip:pos+4+i32(f, pos)]
    target_cfi = image[t+skip:t+4+i32(image, t)]
    print("CFI", cfi.hex(), target_cfi.hex(), "LSDA", lsda.hex() or "absent")
    assert cfi == target_cfi
    return cfi.hex(), lsda.hex()


def read_object(first, second, units, cgu):
    def data(root):
        path, = (root/f"value{units}").glob(f"testmaps.testmaps.*-cgu.{cgu}.rcgu.o")
        return path.read_bytes()
    raw = data(first)
    assert raw == data(second)
    print("two builds", units, cgu, sha(raw))
    return ELFFile(io.BytesIO(raw))


def main():
    assert __debug__ and Path.cwd() == ROOT
    image = Path("artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == SHA
    print("RE-001 #3906 #115", SHA, "pyelftools", elftools.__version__, "Python", sys.version.split()[0])
    print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    first, second = map(Path, sys.argv[1:3])
    assert first.resolve() != second.resolve()
    for p in (PACKET/"value.rs", PACKET/"build.sh", Path("src/node115-base/src/l1_map.rs"),
              Path("research/work-items/RE-008-alt-vote-trackers/harness/Cargo.lock")):
        print(p, sha(p.read_bytes()))
    elf = ELFFile(io.BytesIO(image))
    text = elf.get_section_by_name(".text")
    assert text["sh_addr"] - text["sh_offset"] == 4096
    frames = {f["start"]: f for f in eh_frame_records(image)[1]}
    relative = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8}
    assert relative[0x64df4c0] == 0x1680cab and relative[0x64df4a0] == 0x635de30
    plt = 0x63f0a50
    assert image[plt-4096:plt-4094] == b"\xff\x25"
    resume, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations()
               if r["r_offset"] == plt+6+i32(image, plt-4094)]
    assert resume["r_info_type"] == 7
    assert elf.get_section_by_name(".dynsym").get_symbol(resume["r_info_sym"]).name == "_Unwind_Resume"
    assert frames[0x1c56860]["end"] == 0x1c568b3
    for site, opcode in [(0x1c56895, 0xe9), (0x1c568a0, 0xe8)]:
        assert image[site-4096] == opcode and site+5+i32(image, site-4095) == ROOT_DROP
        print(hex(site), hex(opcode), "->", hex(ROOT_DROP))
    objects = {n: read_object(first, second, 6, n) for n in (2, 4)}
    control = read_object(first, second, 5, 4)
    functions = {}
    for start, (unit, size, tag, _) in CASES.items():
        sym, = [s for s in objects[unit].get_section_by_name(".symtab").iter_symbols()
                if tag in s.name and s["st_info"]["type"] == "STT_FUNC" and s["st_size"] == size]
        functions[start] = sym
    bad, = [s for s in control.get_section_by_name(".symtab").iter_symbols()
            if s.name == functions[ROOT_DROP].name]
    negative = control.get_section(bad["st_shndx"]).data()
    assert len(negative) == bad["st_size"] == 332
    print("five-unit control rejected", len(negative), sha(negative), negative.hex())
    bodies, records, bindings = b"", [], {}
    for start, (unit, size, tag, edges) in CASES.items():
        obj, sym = objects[unit], functions[start]
        end = start + size
        assert text["sh_addr"] <= start < end <= text["sh_addr"]+text.data_size
        assert frames[start]["end"] == end
        sec = obj.get_section(sym["st_shndx"])
        code = sec.data()
        assert sym["st_value"] == 0 and len(code) == size
        target = image[start-4096:end-4096]
        print(hex(start), frames[start], sym.name)
        cfi, lsda = unwind(obj, sym, sec, image, frames[start])
        rels, refs = [], []
        fields = obj.get_section_by_name(".rela"+sec.name).iter_relocations()
        for r, dest in zip(fields, edges, strict=True):
            o, kind, add = r["r_offset"], r["r_info_type"], r["r_addend"]
            symbol = name(obj, r).removeprefix(".text.")
            assert add == -4 and kind == (9 if dest in (FREE, PANIC) else 4)
            if dest in functions:
                assert symbol == functions[dest].name, (symbol, functions[dest].name)
            else:
                assert LEAVES[dest] in symbol
                if dest not in (FREE, PANIC, RESUME):
                    assert "8BTreeMap" in symbol
            assert bindings.setdefault(symbol, dest) == dest
            resolved = relative[dest] if kind == 9 else dest
            assert resolved in frames or resolved == RESUME
            print(f"+{o:#x} kind {kind} {add} {symbol} -> {dest:#x} resolves {resolved:#x}")
            rels.append(dict(offset=o, width=4, kind=kind, addend=add))
            refs.append(dict(symbol=symbol, destination=dest, resolved=resolved))

        def matches(data):
            if len(data) != size:
                return False
            last = 0
            for rel, dest in zip(rels, edges, strict=True):
                off = rel["offset"]
                if code[last:off] != data[last:off] or start+off+4+i32(data, off) != dest:
                    return False
                last = off+4
            return code[last:] == data[last:]

        assert matches(target) and not matches(target[:-1]) and not matches(target+b"\0")
        assert not matches(image[start-4095:end-4095])
        for bit in range(size*8):
            wrong = bytearray(target)
            wrong[bit//8] ^= 1 << (bit%8)
            assert not matches(wrong)
        if start == ROOT_DROP:
            off = rels[10]["offset"]
            wrong = bytearray(target)
            struct.pack_into("<i", wrong, off, 0x24aa710-(start+off+4))
            assert compare(code, wrong, rels)["relocation_qualified"] and not matches(wrong)
            print("redirected second map cleanup rejected")
        stats = compare(code, target, rels)
        assert stats["relocation_qualified"]
        print("rejected length +/-1, shift and", size*8, "flips", stats)
        records.append(dict(start=start, end=end, frame=frames[start], symbol=sym.name, unit=unit,
                            source_offset=len(bodies), source_body_sha256=sha(code),
                            target_body_sha256=sha(target), relocations=rels, references=refs,
                            cfi=cfi, lsda=lsda, comparison=stats))
        bodies += code
    trees = read_object(first, second, 6, 1)
    for dest in (0x2478840, 0x247cd40, 0x2474d20, 0x24726c0):
        label, = [s for s, v in bindings.items() if v == dest]
        sym, = [s for s in trees.get_section_by_name(".symtab").iter_symbols() if s.name == label]
        sec = trees.get_section(sym["st_shndx"])
        target = image[dest-4096:frames[dest]["end"]-4096]
        assert len(sec.data()) == sym["st_size"] and not sym["st_value"]
        print("tree", hex(dest), len(target), sha(target), sym["st_size"], sha(sec.data()))
        if len(target) != len(sec.data()):
            print("extent mismatch")
        else:
            rels = [dict(offset=r["r_offset"], width=4, kind=r["r_info_type"], addend=r["r_addend"])
                    for r in trees.get_section_by_name(".rela"+sec.name).iter_relocations()]
            assert _strict_all(r["kind"] in (2, 9) and r["addend"] == -4 for r in rels)
            print(rels, compare(sec.data(), target, rels))
    info = json.dumps(dict(target_sha256=SHA, records=records), indent=2)+"\n"
    for filename, data in [("census.json", info.encode()), ("bodies.bin", bodies)]:
        if "--write" in sys.argv:
            (PACKET/filename).write_bytes(data)
        assert (PACKET/filename).read_bytes() == data
        print(filename, sha(data))


if __name__ == "__main__":
    main()
