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
        if not (sym["st_value"] == 0 and sec.data_size == sym["st_size"]):
            raise AssertionError()
        return sec

    def fields(sec):
        return [(r["r_offset"], r["r_info_type"], r["r_addend"], name(r))
                for r in obj.get_section_by_name(".rela"+sec.name).iter_relocations()]

    def target(va):
        if not (frames[va]["start"] == va):
            raise AssertionError()
        return image[va-4096:frames[va]["end"]-4096]

    def witness(va, sec):
        data = target(va)
        rels = [dict(offset=o, width=4, kind=k, addend=a) for o, k, a, _ in fields(sec)]
        stats = compare(sec.data(), data, rels)
        if not (stats["relocation_qualified"]):
            raise AssertionError()
        return dict(start=va, symbol=sec.name, body_sha256=sha(sec.data()), comparison=stats)

    drops = [s for s in functions if s["st_size"] == 264 and "13drop_in_place" in s.name
             and "14HashHardQuorum" in s.name]
    sym, = [s for s in drops if "10AbciDigest" in s.name]
    if not (("13drop_in_placeTy" in sym.name) == (unit == "10")):
        raise AssertionError()
    code = section(sym)
    if unit == "10":
        alias, = [s for s in drops if "6L1Hash" in s.name]
        if not (alias["st_shndx"] == sym["st_shndx"]):
            raise AssertionError()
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
            if not (body[off-1] == 0xe8 and site+5+i32(body, off) == start):
                raise AssertionError()
            if not ((off, 4, -4, code.name if unit == "00" else sym.name) in fields(sec)):
                raise AssertionError()
        if unit == "10":
            # The other two pair references in each caller name a second CGU.
            alt = [(o, n) for o, k, a, n in fields(sec)
                   if "13drop_in_placeTy" in n and "14HashHardQuorum" in n and n != sym.name]
            if not (len(alt) == 2 and len({n for _, n in alt}) == 1):
                raise AssertionError()
            if not (frames[0x22fc4b0]["end"] == 0x22fc5a8):
                raise AssertionError()
            if not (len(target(0x22fc4b0)) == 248 != len(code.data())):
                raise AssertionError()
            for o, n in alt:
                if not (body[o-1] == 0xe8 and caller+o+4+i32(body, o) == 0x22fc4b0):
                    raise AssertionError()
                print("Alternate pair site", hex(caller+o-1), "-> 0x22fc4b0, 248 vs 264", n)
        witnesses.append(dict(**witness_row, calls=sites))

    # Prove which map body the exceptional edge reaches in each CGU.
    child, = [s for s in functions if s.name == edges[4][3].removeprefix(".text.")]
    helper = section(child)
    if not ("5L1Map" in child.name and "10CValidator" in child.name and "9Signature" in child.name):
        raise AssertionError()
    if not (fields(helper) == [(98, 9, -4, edges[1][3]), (151, 4, -4, edges[3][3])]):
        raise AssertionError()
    for o, dest in ((98, 0x64df4a0), (151, 0x2448aa0)):
        if not (cleanup+o+4+i32(target(cleanup), o) == dest):
            raise AssertionError()
    witnesses.append(witness(cleanup, helper))
    f = obj.get_section_by_name(".eh_frame").data()
    refs = {r["r_offset"]: r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()}
    pos, = [p-8 for p, r in refs.items() if name(r) == code.name]
    t = frames[start]["fde"]
    if not (f[pos+12:pos+17] == image[t+12:t+17]):
        raise AssertionError()
    table = obj.get_section_by_name(".gcc_except_table."+sym.name)
    for offset, label in [(8, code.name), (17, table.name)]:
        r = refs[pos+offset]
        if not ((name(r), r["r_info_type"], r["r_addend"]) == (label, 2, 0)):
            raise AssertionError()
    at = frames[start]["lsda"]
    if not (table.data_size == 32 and image[at:at+32] == table.data()):
        raise AssertionError()
    cfi = f[pos+21:pos+4+i32(f, pos)]
    if not (cfi == image[t+21:t+4+i32(image, t)]):
        raise AssertionError()
    return sym.name, code.data(), edges, cfi.hex(), table.data().hex(), witnesses


def main():
    if not (__debug__ and Path.cwd() == ROOT):
        raise AssertionError()
    image = Path("artifacts/node/115/hl-node").read_bytes()
    if not (sha(image) == SHA):
        raise AssertionError()
    print("RE-001 #3906 #115", SHA, "pyelftools", elftools.__version__, "Python", sys.version.split()[0])
    print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    model, first, second = map(Path, sys.argv[1:4])
    if not (first.resolve() != second.resolve()):
        raise AssertionError()
    for p in ("Cargo.lock", "Cargo.toml", "b/src/main.rs", "l/src/lib.rs", "u/src/lib.rs"):
        print(p, sha((model/p).read_bytes()))
    elf = ELFFile(io.BytesIO(image))
    text = elf.get_section_by_name(".text")
    if not (text["sh_addr"] - text["sh_offset"] == 4096):
        raise AssertionError()
    frames = {f["start"]: f for f in eh_frame_records(image)[1]}
    relative = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8}
    if not (relative[0x64df4c0] == 0x1680cab and relative[0x64df4a0] == 0x635de30):
        raise AssertionError()
    plt = 0x63f0a50
    if not (image[plt-4096:plt-4094] == b"\xff\x25"):
        raise AssertionError()
    resume, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations()
               if r["r_offset"] == plt+6+i32(image, plt-4094)]
    if not (resume["r_info_type"] == 7):
        raise AssertionError()
    if not (elf.get_section_by_name(".dynsym").get_symbol(resume["r_info_sym"]).name == "_Unwind_Resume"):
        raise AssertionError()
    bodies, records, bindings = b"", [], {}
    for start, (unit, model_name, cleanup, callers) in CASES.items():
        end = start + 264
        if not (text["sh_addr"] <= start < end <= text["sh_addr"]+text.data_size):
            raise AssertionError()
        if not (frames[start]["end"] == end):
            raise AssertionError()
        a, b = (extract(d, start, image, frames) for d in (first, second))
        if not (a == b):
            raise AssertionError()
        name, code, fields, cfi, lsda, witnesses = a
        print(hex(start), frames[start], model_name, "two builds", sha(code), name)
        print("equal CFI", cfi, "equal LSDA", lsda)
        for w in witnesses:
            print("witness", hex(w["start"]), [hex(x) for x in w.get("calls", [])],
                  w["body_sha256"], w["comparison"]["equal_non_relocation_bytes"])
        target = image[start-4096:end-4096]
        rels, refs = [], []
        edges = [0x2478910, 0x64df4a0, 0x64df4a0, 0x2448aa0, cleanup, plt, 0x64df4c0]
        tags = ["4Drop4drop", "_rjem_sdallocx", "_rjem_sdallocx", "dying_next",
                "drop_in_place", "_Unwind_Resume", "panic_in_cleanup"]
        for (off, kind, add, symbol), dest, tag in zip(fields, edges, tags, strict=True):
            if not (tag in symbol and add == -4 and kind == (9 if dest in relative else 4)):
                raise AssertionError()
            if not (bindings.setdefault(symbol, dest) == dest):
                raise AssertionError()
            resolved = relative[dest] if kind == 9 else dest
            if not (resolved in frames or resolved == plt):
                raise AssertionError()
            print(f"+{off:#x} kind {kind} {add} {tag} -> {dest:#x} resolves {resolved:#x}")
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

        if not (matches(target) and not matches(target[:-1]) and not matches(target+b"\0")):
            raise AssertionError()
        if not (not matches(image[start-4095:end-4095])):
            raise AssertionError()
        for i in range(8*len(code)):
            bad = bytearray(target)
            bad[i//8] ^= 1 << (i%8)
            if not (not matches(bad)):
                raise AssertionError()
        other = next(v[2] for v in CASES.values() if v[2] != cleanup)
        wrong = bytearray(target)
        off = fields[4][0]
        struct.pack_into("<i", wrong, off, other - (start+off+4))
        if not (compare(code, wrong, rels)["relocation_qualified"] and not matches(wrong)):
            raise AssertionError()
        stats = compare(code, target, rels)
        if not (stats["relocation_qualified"]):
            raise AssertionError()
        print("Rejected length +/-1, shift, alternate cleanup", hex(other), "and 2112 bit flips", stats)
        records.append(dict(start=start, end=end, frame=frames[start], witnesses=witnesses,
                            model=model_name, symbol=name, source_offset=len(bodies),
                            source_body_sha256=sha(code), target_body_sha256=sha(target),
                            relocations=rels, references=refs, cfi=cfi, lsda=lsda, comparison=stats))
        bodies += code
    if not (records[0]["source_body_sha256"] != records[1]["source_body_sha256"]):
        raise AssertionError()
    info = json.dumps(dict(target_sha256=SHA, records=records), indent=2)+"\n"
    for name, data in [("census.json", info.encode()), ("bodies.bin", bodies)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(data)
        if not ((PACKET/name).read_bytes() == data):
            raise AssertionError()
        print(name, sha(data))


if __name__ == "__main__":
    main()
