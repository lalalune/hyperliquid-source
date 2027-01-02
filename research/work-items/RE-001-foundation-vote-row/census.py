"""RE-001 #3906, static replay for the global vote deque cleanup."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ORDER = PACKET / "../RE-001-node115-alt-vote-ordering"
BASE = ORDER / "base-types/src/lib.rs"
MAP = PACKET / "../RE-001-node115-alt-vote-maps/src/l1_map.rs"
START, END = 0x24aee20, 0x24aee62
EDGES = [(8, 4, "row..action..VoteGlobalAction$", 0x24b47e0),
         (30, 4, "row..Pair$", 0x24acb80),
         (48, 4, "row..Pair$", 0x24acb80),
         (56, 4, "_Unwind_Resume", 0x63f0a50),
         (62, 9, "panic_in_cleanup", 0x64df4c0)]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def signed(data, off):
    return struct.unpack_from("<i", data, off)[0]


def compiled():
    args = ["rustc", "+1.95.0", "--crate-type=lib", "--edition=2024",
            "--target=x86_64-unknown-linux-gnu", "-Copt-level=3", "-Coverflow-checks=yes",
            "-Ccodegen-units=1", "-Crelocation-model=pie", "--emit=obj", str(PACKET / "row.rs")]
    base = ["rustc", "+1.95.0", "--crate-name=base_types", "--crate-type=rlib", "--edition=2024",
            "--target=x86_64-unknown-linux-gnu", "-Copt-level=3", str(BASE)]
    print(*base, "-o <fresh work dir>/libbase_types.rlib")
    print(*args, "--extern base_types=<fresh work dir>/libbase_types.rlib -o <fresh work dir>/row.o")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        types = Path(tmp) / "libbase_types.rlib"
        subprocess.run([*base, "-o", types], check=True)
        args.extend(["--extern", f"base_types={types}"])
        obj = Path(tmp) / "row.o"
        subprocess.run([*args, "-o", obj], check=True)
        return obj.read_bytes()


def inspect(raw, image, fde):
    obj = ELFFile(io.BytesIO(raw))
    syms = obj.get_section_by_name(".symtab")
    sym, = [s for s in syms.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
            and "$LP$row..action..VoteGlobalAction$C$row..Pair$RP$" in s.name]
    code = obj.get_section(sym["st_shndx"])
    if not (sym["st_value"] == 0 and sym["st_size"] == code.data_size == END-START):
        raise AssertionError()

    def name(rel):
        s = syms.get_symbol(rel["r_info_sym"])
        return s.name or obj.get_section(s["st_shndx"]).name

    fields = []
    rels = obj.get_section_by_name(".rela" + code.name).iter_relocations()
    for rel, (off, kind, token, dest) in zip(rels, EDGES, strict=True):
        if not ((rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (off, kind, -4)):
            raise AssertionError()
        if not (token in name(rel)):
            raise AssertionError()
        fields.append(dict(offset=off, kind=kind, width=4, addend=-4))
        print(f"+{off:#x} type {kind} -4 {name(rel)} -> {dest:#x}")

    refs = {r["r_offset"]: r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()}
    frame = obj.get_section_by_name(".eh_frame").data()
    pos, = [k-8 for k, r in refs.items() if name(r) == code.name]
    cie = pos+4-signed(frame, pos+4)
    lsda = ".gcc_except_table." + sym.name
    for off, ref in [(pos+8, code.name), (pos+17, lsda), (cie+19, "DW.ref.rust_eh_personality")]:
        r = refs[off]
        if not ((r["r_info_type"], r["r_addend"], name(r)) == (2, 0, ref)):
            raise AssertionError()
    t, c, l = fde["fde"], fde["cie"], fde["lsda"]
    if not (signed(frame, pos) == signed(image, t) == 44):
        raise AssertionError()
    if not (frame[pos+12:pos+17] == image[t+12:t+17]):
        raise AssertionError()
    if not (frame[pos+21:pos+48] == image[t+21:t+48]):
        raise AssertionError()
    if not (signed(frame, cie) == signed(image, c) == 28):
        raise AssertionError()
    if not (frame[cie:cie+19] == image[c:c+19] and frame[cie+23:cie+32] == image[c+23:c+32]):
        raise AssertionError()
    if not (c+19+signed(image, c+19) == 0x64efa28):
        raise AssertionError()
    table = obj.get_section_by_name(lsda).data()
    if not (len(table) == 28 and table == image[l:l+28]):
        raise AssertionError()
    print("CFI", frame[pos+21:pos+48].hex(), "LSDA", hex(l), table.hex())
    # Negative result for the child. Compare partitions, never substitute table bytes.
    key = name(next(obj.get_section_by_name(".rela" + code.name).iter_relocations()))
    key_code = obj.get_section_by_name(key).data()
    dispatch = 0x24b47e0
    if not (len(key_code) == 758):
        raise AssertionError()
    if not (key_code[:26] == image[dispatch-4096:dispatch-4096+26]):
        raise AssertionError()
    if not (dispatch + 37 + signed(image, dispatch-4096+33) == 0x5ee708):
        raise AssertionError()
    cases = obj.get_section_by_name(".rela.rodata." + key.removeprefix(".text."))
    source_groups = []
    for i, r in enumerate(cases.iter_relocations()):
        if not (r["r_info_type"] == 2 and name(r) == key and r["r_offset"] == i*4):
            raise AssertionError()
        source_groups.append(r["r_addend"] - i*4)
    target_groups = [signed(image, 0x5ee708+4*i)+0x5ee708-dispatch for i in range(110)]
    if not (len(source_groups) == 110 and all(0 <= x < 793 for x in target_groups)):
        raise AssertionError()
    if not (all(0 <= x < len(key_code) for x in source_groups)):
        raise AssertionError()
    different = [i for i in range(110) if source_groups.index(source_groups[i]) != target_groups.index(target_groups[i])]
    if not (different == [12, 14, 102, 109]):
        raise AssertionError()
    print("Unmatched key drop 758 vs 793. Switch group counts", len(set(source_groups)),
          len(set(target_groups)), "different first member at table indices", different)
    return code.data(), fields


def main():
    sys.path.insert(0, str(ROOT / "tools"))
    from fde_extents import eh_frame_records
    from byte_progress import compare
    if not (__debug__ and Path.cwd() == ROOT):
        raise AssertionError()
    image = Path("artifacts/node/115/hl-node").read_bytes()
    if not (sha(image) == SHA):
        raise AssertionError()
    print("RE-001 #3906 Linux x86-64 #115", SHA, "Python", sys.version.split()[0], "pyelftools", elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    for p in (PACKET / "row.rs", BASE, ORDER / "src/action.rs", MAP):
        print(p, sha(p.read_bytes()))
    elf = ELFFile(io.BytesIO(image))
    text = elf.get_section_by_name(".text")
    if not (text["sh_addr"] <= START < END <= text["sh_addr"] + text["sh_size"]):
        raise AssertionError()
    if not (text["sh_addr"]-text["sh_offset"] == 4096):
        raise AssertionError()
    frames = {f["start"]: f for f in eh_frame_records(image)[1]}
    if not (frames[START]["end"] == END):
        raise AssertionError()
    print("FDE", frames[START])
    for caller, call, dest in [(0x2421da0, 0x2421e6f, 0x24ba4d0), (0x24ba4d0, 0x24ba5d7, START)]:
        if not (caller <= call < frames[caller]["end"] and image[call-4096] == 232):
            raise AssertionError()
        if not (call+5+signed(image, call-4095) == dest):
            raise AssertionError()
        print(f"{call:#x} -> {dest:#x}")
    dyn = {r["r_offset"]: r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()}
    for slot, dest in [(0x64df4c0, 0x1680cab), (0x64efa28, 0x5cad7b0)]:
        if not (dyn[slot]["r_info_type"] == 8 and dyn[slot]["r_addend"] == dest):
            raise AssertionError()
        print(f"RELATIVE {slot:#x} -> {dest:#x}")
    plt = 0x63f0a50
    if not (image[plt-4096:plt-4094] == b"\xff\x25"):
        raise AssertionError()
    unwind, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations()
               if r["r_offset"] == plt+6+signed(image, plt-4094)]
    if not (unwind["r_info_type"] == 7):
        raise AssertionError()
    if not (elf.get_section_by_name(".dynsym").get_symbol(unwind["r_info_sym"]).name == "_Unwind_Resume"):
        raise AssertionError()
    for helper in (0x24b47e0, 0x24acb80):
        end = frames[helper]["end"]
        print(f"field drop {helper:#x}..{end:#x}", sha(image[helper-4096:end-4096]))
    # Deallocation strides for nonempty small maps.
    if not (image[0x24acbdb-4096:0x24acbdf-4096] == bytes.fromhex("48c1e605")):
        raise AssertionError()
    if not (image[0x24acc7d-4096:0x24acc85-4096] == bytes.fromhex("48c1e002488d3480")):
        raise AssertionError()
    obj = compiled()
    if not (compiled() == obj):
        raise AssertionError()
    print("identical objects", sha(obj))
    raw, fields = inspect(obj, image, frames[START])
    rematch = PACKET.parent / "RE-002-node115-harness-rematch-01/census.json"
    pair, = [r for r in json.loads(rematch.read_bytes())["records"] if r["start"] == START]
    off = pair["source_offset"]
    if not (raw == Path(pair["source_path"]).read_bytes()[off:off+len(raw)]):
        raise AssertionError()
    if not (fields == pair["relocations"] and pair["end"] == END):
        raise AssertionError()
    print("Generic pair control", pair["symbol"], "same bytes and relocation fields")
    target = image[START-4096:END-4096]

    old = Path("research/work-items/RE-002-i3929-harness-same-extent-census")
    prior = json.loads((old / "census.json").read_bytes())["records"][1016]
    if not (prior["id"] == "node115-i3929-hse-24aee20" and not prior["relocation_qualified"]):
        raise AssertionError()
    off = prior["source_offset"]
    negative = (old / "bodies.bin").read_bytes()[off:off+len(raw)]
    if not (sha(negative) == prior["source_body_sha256"]):
        raise AssertionError()
    result = compare(negative, target, prior["relocations"])
    if not (result["non_relocation_difference_offsets"] == [15, 40]):
        raise AssertionError()
    if not (all(signed(negative, o) == 224 and signed(target, o) == 240 for o in (15, 40))):
        raise AssertionError()
    print("HTTP candidate, offsets 224 instead of 240", result)

    def accepts(data):
        return (len(data) == len(raw) and compare(raw, data, fields)["relocation_qualified"]
                and all(START+o+4+signed(data, o) == d for o, _, _, d in EDGES))

    if not (accepts(target) and not accepts(target[:-1]) and not accepts(target+b"\xcc")):
        raise AssertionError()
    for bit in range(len(raw)*8):
        bad = bytearray(target)
        bad[bit//8] ^= 1 << (bit%8)
        if not (not accepts(bad)):
            raise AssertionError()
    print("Rejected both length changes and all", len(raw)*8, "single-bit changes")
    stats = compare(raw, target, fields)
    print(stats)
    row = dict(start=START, end=END, source_offset=0, source_body_sha256=sha(raw),
               target_body_sha256=sha(target), relocations=fields, comparison=stats,
               destinations=[hex(d) for _, _, _, d in EDGES])
    doc = json.dumps(dict(target_sha256=SHA, records=[row]), indent=2)+"\n"
    for path, data in [(PACKET / "bodies.bin", raw), (PACKET / "census.json", doc.encode())]:
        if "--write" in sys.argv:
            path.write_bytes(data)
        if not (path.read_bytes() == data):
            raise AssertionError()
        print(path, sha(data))


if __name__ == "__main__":
    main()
