"""Compare paired #115 map drops, including caller and cleanup edges."""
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
WINDOW_PREFIX = "node115-foundation-map-pairs-"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import eh_frame_records

# Length, negative-control length, representative, caller FDE and direct calls.
CASES = {
    0x22fc4b0: (248, 411, "Record<Address,CValidator>",
                {0x2687a60: (0x2687cbd, 0x2687d1c), 0x268b5a0: (0x268b81d, 0x268b88c)}),
    0x23074c0: (362, 395, "Record<Validator,CValidator>",
                {0x2931890: (0x29318bd, 0x293190d)}),
    0x23043d0: (362, 395, "ValueState<Validator,CValidator>",
                {0x2306690: (0x23066bd, 0x230671d)}),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def i32(b, offset):
    return struct.unpack_from("<i", b, offset)[0]


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for n, (row, start) in enumerate(zip(records, CASES, strict=True)):
        if not (row["start"] == start and row["end"] == start + CASES[start][0]):
            raise AssertionError()
        if start != 0x23074c0:  # Both controls are already registered.
            continue
        windows.append(dict(id=WINDOW_PREFIX + f"{start:x}", start=start, end=row["end"],
            label=f"core::ptr::drop_in_place<{CASES[start][2]}> layout model ({start:#x})",
            dependency="rust-core", component="foundation", target="node115",
            target_body_sha256=row["target_body_sha256"], evidence=info,
            source=dict(path=body, encoding="binary", offset=row["source_offset"],
                        length=CASES[start][0], body_sha256=row["source_body_sha256"]),
            source_kind="node115-base L1Map with stand-in types, rustc 1.95.0, rotation-max-header-size=5",
            boundary_basis="Complete #115 .text FDE with direct calls and checked LSDA",
            relocations=dict(path=info, pointer=["records", n, "relocations"])))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=windows)


def extract(directory, start, image, frames):
    size, negative, _, callers = CASES[start]
    obj = ELFFile(io.BytesIO((directory/"pairs5.o").read_bytes()))
    control = ELFFile(io.BytesIO((directory/"pairs6.o").read_bytes()))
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

    outer = "10ValueState" if start == 0x23043d0 else "6Record"
    key = "7Address" if start == 0x22fc4b0 else "9Validator"
    sym, = [s for s in functions if "13drop_in_place" in s.name and outer in s.name
            and key in s.name and "3Vec" not in s.name]
    code = section(sym)
    if not (code.data_size == size):
        raise AssertionError()
    bad, = [s for s in control.get_section_by_name(".symtab").iter_symbols() if s.name == sym.name]
    if not (bad["st_size"] == negative != size):
        raise AssertionError()
    edges = fields(code)
    witnesses = []
    for caller, sites in callers.items():
        body = target(caller)
        for site in sites:
            off = site + 1 - caller
            if not (body[off-1] == 0xe8 and site+5+i32(body, off) == start):
                raise AssertionError()
        if start == 0x22fc4b0:
            # Same two deserializers checked in the quorum-drop packet.
            witnesses.append(dict(start=caller, calls=sites, target_body_sha256=sha(body)))
            continue
        cs, = [s for s in functions if "3Vec" in s.name and "13drop_in_place" in s.name
               and ("5Entry" if start == 0x23043d0 else "6Record") in s.name]
        sec = section(cs)
        witness_row = witness(caller, sec)
        for site in sites:
            if not ((site+1-caller, 4, -4, code.name) in fields(sec)):
                raise AssertionError()
        witnesses.append(dict(**witness_row, calls=sites))

    def child(index):
        s, = [s for s in functions if s.name == edges[index][3].removeprefix(".text.")]
        return section(s)

    helper = child(4)
    if not ("5L1Map" in helper.name and "10CValidator" in helper.name and "9Signature" in helper.name):
        raise AssertionError()
    if not (fields(helper) == [(33, 9, -4, edges[0][3]), (151, 4, -4, edges[3][3])]):
        raise AssertionError()
    for o, dest in ((33, 0x64df4a0), (151, 0x2448aa0)):
        if not (0x22fdf30+o+4+i32(target(0x22fdf30), o) == dest):
            raise AssertionError()
    witnesses.append(witness(0x22fdf30, helper))
    if start == 0x22fc4b0:
        tree = child(1)
        if not ("8BTreeMap" in tree.name and "7Address" in tree.name):
            raise AssertionError()
        rels = [dict(offset=o, width=4, kind=k, addend=a) for o, k, a, _ in fields(tree)]
        result = compare(tree.data(), target(0x2478910), rels)
        if not (len(result["non_relocation_difference_offsets"]) == 18):
            raise AssertionError()
        witnesses.append(dict(start=0x2478910, symbol=tree.name, comparison=result,
                              body_sha256=sha(tree.data()), relocations=rels))
    for index, va in ((1, 0x24444f0), (3, 0x2448aa0)):
        if index == 1 and start == 0x22fc4b0:
            continue
        if not (("9Validator" if index == 1 else "10CValidator") in edges[index][3]):
            raise AssertionError()
        if not ("9Signature" in edges[index][3]):
            raise AssertionError()
        drain = child(index)
        if not (drain.data_size == 922 and len(target(va)) == 938):
            raise AssertionError()
        witnesses.append(dict(start=va, symbol=drain.name, body_sha256=sha(drain.data()),
                              target_body_sha256=sha(target(va)), source_length=drain.data_size,
                              target_length=len(target(va)), comparison_mode="extent-mismatch"))
    cfi, table = unwind(obj, name, sym, code, start, image, frames, 32 if size == 248 else 36)
    return sym.name, code.data(), edges, cfi.hex(), table.hex(), witnesses


def unwind(obj, name, sym, code, start, image, frames, expected):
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
    if not (table.data_size == expected and image[at:at+table.data_size] == table.data()):
        raise AssertionError()
    cfi = f[pos+21:pos+4+i32(f, pos)]
    target_cfi = image[t+21:t+4+i32(image, t)]
    if start == 0x24444f0:
        if not (target_cfi.endswith(b"\x0e\x40") and cfi == target_cfi + b"\0"*4):
            raise AssertionError()
        print("0x24444f0 CFI target", target_cfi.hex(), "object adds four DW_CFA_nop")
    else:
        if not (cfi == target_cfi):
            raise AssertionError()
    return cfi, table.data()


def check_trees(first, second, image, elf, frames, relative):
    """ThinLTO builds of the same map types, witnesses only."""
    def object_data(root):
        path, = (root/"trees").glob("testmaps.testmaps.*-cgu.0.rcgu.o")
        return path.read_bytes()

    data = object_data(first)
    if not (data == object_data(second)):
        raise AssertionError()
    print("ThinLTO CGU 0", sha(data))
    obj = ELFFile(io.BytesIO(data))
    syms = obj.get_section_by_name(".symtab")

    def name(r):
        s = syms.get_symbol(r["r_info_sym"])
        return s.name or obj.get_section(s["st_shndx"]).name

    def read(va, size):
        section, = [s for s in elf.iter_sections() if s["sh_flags"] & 2
                    and s["sh_addr"] <= va and va+size <= s["sh_addr"]+s.data_size]
        off = va - section["sh_addr"] + section["sh_offset"]
        return image[off:off+size]

    def location(label, va):
        sec = obj.get_section_by_name(label)
        r, = obj.get_section_by_name(".rela"+label).iter_relocations()
        if not ((r["r_offset"], r["r_info_type"], r["r_addend"]) == (0, 1, 0)):
            raise AssertionError()
        record = sec.data()
        if not (len(record) == 24 and read(va, 24) == record):
            raise AssertionError()
        length, line, column = struct.unpack_from("<QII", record, 8)
        path = obj.get_section_by_name(name(r)).data()[:length]
        if not (len(path) == 95 and path == read(relative[va], length)):
            raise AssertionError()
        if not (path.endswith(b"/library/alloc/src/collections/btree/navigate.rs")):
            raise AssertionError()
        if not ((line, column) == {0x642fba8: (600, 48), 0x642fc20: (198, 39)}[va]):
            raise AssertionError()
        print(hex(va), hex(relative[va]), path.decode(), line, column)

    if not (relative[0x64df830] == 0x1680c10 in frames):
        raise AssertionError()
    for start, key, op in [(0x24444f0, "9Validator", "dying_next"),
                           (0x2448aa0, "10CValidator", "dying_next"),
                           (0x2478910, "7Address", "8BTreeMap")]:
        sym, = [s for s in syms.iter_symbols() if s["st_size"] and op in s.name
                and key in s.name and "9Signature" in s.name]
        code = obj.get_section(sym["st_shndx"])
        size = frames[start]["end"] - start
        if not (size == code.data_size == sym["st_size"] and sym["st_value"] == 0):
            raise AssertionError()
        target = read(start, size)
        dests = [0x64df4a0]*4 + [0x642fba8, 0x64df830]
        if op == "dying_next":
            dests += [0x642fc20, 0x64df830]
        rels = []
        fields = obj.get_section_by_name(".rela"+code.name).iter_relocations()
        for r, dest in zip(fields, dests, strict=True):
            pos = r["r_offset"]
            if not (start+pos+4+i32(target, pos) == dest and r["r_addend"] == -4):
                raise AssertionError()
            kind = r["r_info_type"]
            label = name(r)
            if dest in (0x642fc20, 0x642fba8):
                if not (kind == 2):
                    raise AssertionError()
                location(label, dest)
            else:
                if not (kind == 9):
                    raise AssertionError()
                if not (("unwrap_failed" if dest == 0x64df830 else "_rjem_sdallocx") in label):
                    raise AssertionError()
            rels.append(dict(offset=pos, width=4, kind=kind, addend=-4))
        stats = compare(code.data(), target, rels)
        if not (stats["relocation_qualified"]):
            raise AssertionError()
        cfi, table = unwind(obj, name, sym, code, start, image, frames, 20 if size == 938 else 16)
        print(hex(start), sym.name, sha(code.data()), sha(target), stats)
        print("bindings", [(x["offset"], hex(d)) for x, d in zip(rels, dests)])
        print("source CFI", cfi.hex(), "equal LSDA", table.hex())


def main():
    if not (__debug__ and Path.cwd() == ROOT):
        raise AssertionError()
    image = Path("artifacts/node/115/hl-node").read_bytes()
    if not (sha(image) == SHA):
        raise AssertionError()
    print("RE-001 #3906 #115", SHA, "pyelftools", elftools.__version__, "Python", sys.version.split()[0])
    print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    first, second = map(Path, sys.argv[1:3])
    if not (first.resolve() != second.resolve()):
        raise AssertionError()
    for p in (PACKET/"pairs.rs", PACKET/"build.sh", Path("src/node115-base/src/l1_map.rs"),
              Path("research/work-items/RE-008-alt-vote-trackers/harness/Cargo.lock")):
        print(p, sha(p.read_bytes()))
    for filename in ("pairs5.o", "pairs6.o"):
        data = (first/filename).read_bytes()
        if not (data == (second/filename).read_bytes()):
            raise AssertionError()
        print(filename, sha(data))
    elf = ELFFile(io.BytesIO(image))
    text = elf.get_section_by_name(".text")
    if not (text["sh_addr"] - text["sh_offset"] == 4096):
        raise AssertionError()
    frames = {f["start"]: f for f in eh_frame_records(image)[1]}
    relative = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8}
    if not (relative[0x64df4c0] == 0x1680cab and relative[0x64df4a0] == 0x635de30):
        raise AssertionError()
    check_trees(first, second, image, elf, frames, relative)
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
    for start, (size, negative, model_name, callers) in CASES.items():
        end = start + size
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
        print("Threshold 6 extent mismatch", negative, "vs", size)
        for w in witnesses:
            print("witness", hex(w["start"]), [hex(x) for x in w.get("calls", [])],
                  w.get("comparison", {}).get("relocation_qualified", w.get("comparison_mode", "xref only")))
        target = image[start-4096:end-4096]
        rels, refs = [], []
        first_tree = 0x2478910 if size == 248 else 0x24444f0
        edges = [0x64df4a0, first_tree, 0x64df4a0, 0x2448aa0, 0x22fdf30, plt, 0x64df4c0]
        tags = ["_rjem_sdallocx", "8BTreeMap" if size == 248 else "dying_next",
                "_rjem_sdallocx", "dying_next", "5L1Map", "_Unwind_Resume", "panic_in_cleanup"]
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
        other = 0x26aa660
        wrong = bytearray(target)
        off = fields[4][0]
        struct.pack_into("<i", wrong, off, other - (start+off+4))
        if not (compare(code, wrong, rels)["relocation_qualified"] and not matches(wrong)):
            raise AssertionError()
        stats = compare(code, target, rels)
        if not (stats["relocation_qualified"]):
            raise AssertionError()
        print("Rejected length +/-1, shift, alternate cleanup", hex(other), "and", 8*size, "bit flips", stats)
        records.append(dict(start=start, end=end, frame=frames[start], witnesses=witnesses,
                            model=model_name, symbol=name, source_offset=len(bodies),
                            source_body_sha256=sha(code), target_body_sha256=sha(target),
                            relocations=rels, references=refs, cfi=cfi, lsda=lsda, comparison=stats))
        bodies += code
    if not (len({r["source_body_sha256"] for r in records}) == len(CASES)):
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
