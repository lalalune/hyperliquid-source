"""Compare two distinct #115 quorum layouts, including caller and cleanup edges."""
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
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import eh_frame_records

# CGU, drop model, second map cleanup, caller FDE with call sites
CASES = {
    0x187e6d0: ("00", "HashHardQuorum<AbciDigest>", 0x187fe30,
                {0x1a11880: (0x1a11f6d, 0x1a1225b)}),
    0x26aaa20: ("10", "(u64, HashHardQuorum<AbciDigest>)", 0x26aa660,
                {0x2687a60: (0x2687cfb,), 0x268b5a0: (0x268b870,)}),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def i32(b, offset):
    return struct.unpack_from("<i", b, offset)[0]


def extract(directory, start, image, frames):
    unit, _, cleanup, callers = CASES[start]
    path, = (Path(directory) / "x86_64-unknown-linux-gnu/release/deps").glob(
        f"alt_state_decode_bin-*.alt_state_decode-*.alt_state_decode.*-cgu.{unit}.rcgu.o.rcgu.o")
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    symbols = obj.get_section_by_name(".symtab")

    def name(r):
        s = symbols.get_symbol(r["r_info_sym"])
        return s.name or obj.get_section(s["st_shndx"]).name

    functions = [s for s in symbols.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
    def section(sym):
        sec = obj.get_section(sym["st_shndx"])
        assert sym["st_value"] == 0 and sec.data_size == sym["st_size"]
        return sec

    def fields(sec):
        return [(r["r_offset"], r["r_info_type"], r["r_addend"], name(r))
                for r in obj.get_section_by_name(".rela"+sec.name).iter_relocations()]

    def target(va):
        assert frames[va]["start"] == va
        return image[va-4096:frames[va]["end"]-4096]

    def witness(va, sec):
        data = target(va)
        rels = [dict(offset=o, width=4, kind=k, addend=a) for o, k, a, _ in fields(sec)]
        stats = compare(sec.data(), data, rels)
        assert stats["relocation_qualified"]
        return dict(start=va, symbol=sec.name, body_sha256=sha(sec.data()), comparison=stats)

    drops = [s for s in functions if s["st_size"] == 264 and "13drop_in_place" in s.name
             and "14HashHardQuorum" in s.name]
    sym, = [s for s in drops if "10AbciDigest" in s.name]
    assert ("13drop_in_placeTy" in sym.name) == (unit == "10")
    code = section(sym)
    if unit == "10":
        alias, = [s for s in drops if "6L1Hash" in s.name]
        assert alias["st_shndx"] == sym["st_shndx"]
    edges = fields(code)
    witnesses = []
    for caller, sites in callers.items():
        body = target(caller)
        cs, = [s for s in functions if s["st_size"] == len(body) and "14HashHardQuorum" in s.name
               and "10AbciDigest" in s.name and ("10VecVisitor" if unit == "10" else "9any_inner") in s.name]
        sec = section(cs)
        witness_row = witness(caller, sec)
        for site in sites:
            off = site + 1 - caller
            assert body[off-1] == 0xe8 and site+5+i32(body, off) == start
            assert (off, 4, -4, code.name if unit == "00" else sym.name) in fields(sec)
        if unit == "10":
            # The other two pair references in each caller name a second CGU.
            alt = [(o, n) for o, k, a, n in fields(sec)
                   if "13drop_in_placeTy" in n and "14HashHardQuorum" in n and n != sym.name]
            assert len(alt) == 2 and len({n for _, n in alt}) == 1
            assert frames[0x22fc4b0]["end"] == 0x22fc5a8
            assert len(target(0x22fc4b0)) == 248 != len(code.data())
            for o, n in alt:
                assert body[o-1] == 0xe8 and caller+o+4+i32(body, o) == 0x22fc4b0
                print("Alternate pair site", hex(caller+o-1), "-> 0x22fc4b0, 248 vs 264", n, flush=True)
        witnesses.append(dict(**witness_row, calls=sites))

    # Prove which map body the exceptional edge reaches in each CGU.
    child, = [s for s in functions if s.name == edges[4][3].removeprefix(".text.")]
    helper = section(child)
    assert "5L1Map" in child.name and "10CValidator" in child.name and "9Signature" in child.name
    assert fields(helper) == [(98, 9, -4, edges[1][3]), (151, 4, -4, edges[3][3])]
    for o, dest in ((98, 0x64df4a0), (151, 0x2448aa0)):
        assert cleanup+o+4+i32(target(cleanup), o) == dest
    witnesses.append(witness(cleanup, helper))
    f = obj.get_section_by_name(".eh_frame").data()
    refs = {r["r_offset"]: r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()}
    pos, = [p-8 for p, r in refs.items() if name(r) == code.name]
    t = frames[start]["fde"]
    assert f[pos+12:pos+17] == image[t+12:t+17]
    table = obj.get_section_by_name(".gcc_except_table."+sym.name)
    for offset, label in [(8, code.name), (17, table.name)]:
        r = refs[pos+offset]
        assert (name(r), r["r_info_type"], r["r_addend"]) == (label, 2, 0)
    at = frames[start]["lsda"]
    assert table.data_size == 32 and image[at:at+32] == table.data()
    cfi = f[pos+21:pos+4+i32(f, pos)]
    assert cfi == image[t+21:t+4+i32(image, t)]
    return sym.name, code.data(), edges, cfi.hex(), table.data().hex(), witnesses


def main():
    assert __debug__ and Path.cwd() == ROOT
    image = Path("artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == SHA
    print("RE-001 #3906 #115", SHA, "pyelftools", elftools.__version__, "Python", sys.version.split()[0], flush=True)
    print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip(), flush=True)
    model, first, second = map(Path, sys.argv[1:4])
    assert first.resolve() != second.resolve()
    for p in ("Cargo.lock", "Cargo.toml", "b/src/main.rs", "l/src/lib.rs", "u/src/lib.rs"):
        print(p, sha((model/p).read_bytes()), flush=True)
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
    bodies, records, bindings = b"", [], {}
    for start, (unit, model_name, cleanup, callers) in CASES.items():
        end = start + 264
        assert text["sh_addr"] <= start < end <= text["sh_addr"]+text.data_size
        assert frames[start]["end"] == end
        a, b = (extract(d, start, image, frames) for d in (first, second))
        assert a == b
        name, code, fields, cfi, lsda, witnesses = a
        print(hex(start), frames[start], model_name, "two builds", sha(code), name, flush=True)
        print("equal CFI", cfi, "equal LSDA", lsda, flush=True)
        for w in witnesses:
            print("witness", hex(w["start"]), [hex(x) for x in w.get("calls", [])],
                  w["body_sha256"], w["comparison"]["equal_non_relocation_bytes"], flush=True)
        target = image[start-4096:end-4096]
        rels, refs = [], []
        edges = [0x2478910, 0x64df4a0, 0x64df4a0, 0x2448aa0, cleanup, plt, 0x64df4c0]
        tags = ["4Drop4drop", "_rjem_sdallocx", "_rjem_sdallocx", "dying_next",
                "drop_in_place", "_Unwind_Resume", "panic_in_cleanup"]
        for (off, kind, add, symbol), dest, tag in zip(fields, edges, tags, strict=True):
            assert tag in symbol and add == -4 and kind == (9 if dest in relative else 4)
            assert bindings.setdefault(symbol, dest) == dest
            resolved = relative[dest] if kind == 9 else dest
            assert resolved in frames or resolved == plt
            print(f"+{off:#x} kind {kind} {add} {tag} -> {dest:#x} resolves {resolved:#x}", flush=True)
            rels.append(dict(offset=off, width=4, kind=kind, addend=add))
            refs.append(dict(symbol=symbol, destination=dest, resolved=resolved))

        def matches(data):
            if len(data) != len(code):
                return False
            last = 0
            for (o, *_), dest in zip(fields, edges, strict=True):
                if code[last:o] != data[last:o] or start+o+4+i32(data, o) != dest:
                    return False
                last = o+4
            return code[last:] == data[last:]

        assert matches(target) and not matches(target[:-1]) and not matches(target+b"\0")
        assert not matches(image[start-4095:end-4095])
        for i in range(8*len(code)):
            bad = bytearray(target)
            bad[i//8] ^= 1 << (i%8)
            assert not matches(bad)
        other = next(v[2] for v in CASES.values() if v[2] != cleanup)
        wrong = bytearray(target)
        off = fields[4][0]
        struct.pack_into("<i", wrong, off, other - (start+off+4))
        assert compare(code, wrong, rels)["relocation_qualified"] and not matches(wrong)
        stats = compare(code, target, rels)
        assert stats["relocation_qualified"]
        print("Rejected length +/-1, shift, alternate cleanup", hex(other), "and 2112 bit flips", stats, flush=True)
        records.append(dict(start=start, end=end, frame=frames[start], witnesses=witnesses,
                            model=model_name, symbol=name, source_offset=len(bodies),
                            source_body_sha256=sha(code), target_body_sha256=sha(target),
                            relocations=rels, references=refs, cfi=cfi, lsda=lsda, comparison=stats))
        bodies += code
    assert records[0]["source_body_sha256"] != records[1]["source_body_sha256"]
    info = json.dumps(dict(target_sha256=SHA, records=records), indent=2)+"\n"
    for name, data in [("census.json", info.encode()), ("bodies.bin", bodies)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(data)
        assert (PACKET/name).read_bytes() == data
        print(name, sha(data), flush=True)


if __name__ == "__main__":
    main()
