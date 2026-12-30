"""#3906. Match ValueState sequence visitors with distinct map-key pairs."""
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-foundation-value-seq-"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import eh_frame_records

# Reader: outer decoder, call VA, vks & hvs visitor destinations, hvs key, value.
READERS = {
    0x1874830: (0x1c1d0b0, 0x1c1d9fa, 0x2724670, 0x27277f0, "CValidator", "Signature"),
    0x1874ae0: (0x1914770, 0x191510b, 0x2727270, 0x2726bf0, "NoVoter", "()"),
    0x1874fd0: (0x1ab4fb0, 0x1ab58fa, 0x2727270, 0x2727d70, "Address", "()"),
    0x1875280: (0x198fa70, 0x19903c7, 0x2727270, 0x27281f0, "CValidator", "()"),
    0x1875770: (0x195d870, 0x195e233, 0x2724670, 0x2724470, "NoVoter", "Signature"),
}


# Caller, call, size, reader in that caller, second tree drop, unwind helper.
DROPS = {
    0x1886970: (0x1914770, 0x1915756, 255, 0x1874ae0, 0x24752b0, 0x24752b0),
    0x1888ac0: (0x198fa70, 0x1990a5d, 276, 0x1875280, 0x24726c0, 0x187ab20),
    0x188c0f0: (0x195d870, 0x195e874, 276, 0x1875770, 0x2477960, 0x187db30),
    0x2304d10: (0x2305b60, 0x2305b8d, 266, 0x1875280, 0x24726c0, 0x22faa40),
}
# rmp-serde any_inner, owner allocated by ValueState visitor. Addresses
# are reviewed destination VAs, including the two jump table bases.
OUTER = {
    0x1ab4fb0: (0x19448b0, 0x1944e3f, 5464, 0x1874fd0),
    0x1c1d0b0: (0x18f0390, 0x18f0768, 5460, 0x1874830),
}
OPERANDS = {
    0x1ab4fb0: [
        0x641ccb0, 0x550978, 0x64e3ce0, 0x550cfc, 0x18ac2f0, 0x19ccaf0, 0x18c7950,
        0x1a2d660, 0x1a2d660, 0x64df4a0, 0x641f830, 0x641ce90, 0x17fbb40, 0x641ccb0,
        0x5cbb8c, 0x24a7c50, 0x4325c4, 0x18be120, 0x246e3a0, 0x24794d0, 0x64df4a0,
        0x1874fd0, 0x18c7950, 0x24794d0, 0x5cbb8f, 0x24a7c50, 0x4325c4, 0x18be120,
        0x24794d0, 0x284b360, 0x64df4a0, 0x64dfca8, 0x283fa80, 0x189f500, 0x641f830,
        0x641ce90, 0x17fbb40, 0x18872f0, 0x64df4a0, 0x2859240, 0x18872f0, 0x283fa80,
        0x5cbb8f, 0x24a7c50, 0x43351a, 0x18be120, 0x5cbb8c, 0x24a7c50, 0x43351a,
        0x18be120, 0x641f9b0, 0x64df848, 0x641f9f8, 0x64df848, 0x641f9c8, 0x64df848,
        0x641f9b0, 0x64df520, 0x641f9c8, 0x64df520, 0x641f9f8, 0x64df520, 0x641fa10,
        0x64df848, 0x18872f0, 0x1893df0, 0x1893df0, 0x1879490, 0x1893df0, 0x64df4c0,
        0x1879490, 0x64df4c0, 0x1879990, 0x1879490, 0x63f0a50, 0x64df4c0,
    ],
    0x1c1d0b0: [
        0x641ccb0, 0x5b9450, 0x64e4aa8, 0x5b97d4, 0x18ac2f0, 0x19ccaf0, 0x193d050,
        0x1b7fe50, 0x1b7fe50, 0x64df4a0, 0x641f830, 0x641ce90, 0x17fbb40, 0x641ccb0,
        0x5cbb8c, 0x24a7c50, 0x4325c4, 0x18be120, 0x2472ae0, 0x24719a0, 0x64df4a0,
        0x1874830, 0x193d050, 0x24719a0, 0x5cbb8f, 0x24a7c50, 0x4325c4, 0x18be120,
        0x24719a0, 0x2849d40, 0x64df4a0, 0x64dfca8, 0x283e120, 0x189f500, 0x641f830,
        0x641ce90, 0x17fbb40, 0x188d680, 0x64df4a0, 0x2859b30, 0x188d680, 0x283e120,
        0x5cbb8f, 0x24a7c50, 0x43351a, 0x18be120, 0x5cbb8c, 0x24a7c50, 0x43351a,
        0x18be120, 0x641f9b0, 0x64df848, 0x641f9f8, 0x64df848, 0x641f9c8, 0x64df848,
        0x641f9b0, 0x64df520, 0x641f9c8, 0x64df520, 0x641f9f8, 0x64df520, 0x641fa10,
        0x64df848, 0x188d680, 0x1896a60, 0x1896a60, 0x187e9f0, 0x1896a60, 0x64df4c0,
        0x187e9f0, 0x64df4c0, 0x187fe30, 0x187e9f0, 0x63f0a50, 0x64df4c0,
    ],
}
CASES = {v: 688 for v in READERS} | {v: d[2] for v, d in DROPS.items()}
CASES.update({v: d[2] for v, d in OUTER.items()})


def model_type(start):
    reader = DROPS[start][3] if start in DROPS else start
    if start in OUTER:
        reader = OUTER[start][3]
    key, value = READERS[reader][-2:]
    label = f"ValueState<Validator, {key}, {value}>"
    return f"(UserUsd, {label})" if start == 0x2304d10 else label


def sha(data):
    return hashlib.sha256(data).hexdigest()


def i32(data, at):
    return struct.unpack_from("<i", data, at)[0]


def destinations(first, second, signatures):
    invalid = [0x641f830, 0x641ce90, 0x17fbb40]
    tree, cleanup = (0x24444f0, 0x187e9f0) if signatures else (0x244be40, 0x1879490)
    return (invalid + [first, second, 0x64df4a0] + invalid + [tree]
            + [0x642e2b8, 0x64df520] * 2 + [cleanup, 0x63f0a50, 0x64df4c0])


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for n, (row, start) in enumerate(zip(records, CASES, strict=True)):
        assert row["start"] == start and row["end"] == start + CASES[start]
        # Already registered in e277452a6d, f50c808493 and e73b69167d. Keep all seven
        # witnesses in records without moving their relocation pointers.
        if start in READERS or start in (0x1886970, 0x188c0f0):
            continue
        windows.append(dict(id=WINDOW_PREFIX + f"{start:x}", start=start, end=row["end"],
            label=f"{row['model']} layout model ({start:#x})",
            dependency="rust-core" if start in DROPS else ("vendored-crates" if start in OUTER else None),
            component="foundation", target="node115",
            target_body_sha256=row["target_body_sha256"], evidence=info,
            source=dict(path=body, encoding="binary", offset=row["source_offset"],
                        length=CASES[start], body_sha256=row["source_body_sha256"]),
            source_kind="RE-008 alt vote tracker harness with stand-in types, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete #115 .text FDE with direct caller and checked LSDA",
            relocations=dict(path=info, pointer=["records", n, "relocations"])))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=windows)


def extract_unit(directory, image, frames, unit):
    path, = (Path(directory) / "x86_64-unknown-linux-gnu/release/deps").glob(
        f"alt_state_decode_bin-*.alt_state_decode-*.alt_state_decode.*-cgu.{unit}.rcgu.o.rcgu.o")
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    symbols = obj.get_section_by_name(".symtab")

    def name(r):
        s = symbols.get_symbol(r["r_info_sym"])
        return s.name or obj.get_section(s["st_shndx"]).name

    refs = {r["r_offset"]: r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()}
    f = obj.get_section_by_name(".eh_frame").data()
    candidates = [s for s in symbols.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
                  and "10ValueState" in s.name]
    result = {}
    for start, size in CASES.items():
        if (unit == "14") != (start == 0x2304d10):
            continue
        if start in DROPS:
            key, value = READERS[DROPS[start][3]][-2:]
            prefix = r"13drop_in_placeINt[a-zA-Z0-9]+_16alt_state_decode10ValueState"
            if unit == "14":
                prefix = r"7UserUsdINt[a-zA-Z0-9]+_10ValueState"
        else:
            key, value = READERS[OUTER[start][3] if start in OUTER else start][-2:]
            prefix = r"9___Visitor"
        suffix = r"Nt[a-zA-Z0-9]+_9Signature" if value == "Signature" else "u"
        visitor = rf"{prefix}Nt[a-zA-Z0-9]+_9ValidatorNt[a-zA-Z0-9]+_{len(key)}{key}{suffix}E"
        sym, = [s for s in candidates if s["st_size"] == size and re.search(visitor, s.name)
                and (start in DROPS or (start in OUTER and "9any_inner" in s.name)
                     or ("9visit_seq" in s.name and "15SeqDeserializer" in s.name))]
        code = obj.get_section(sym["st_shndx"])
        assert sym["st_value"] == 0 and sym["st_size"] == code.data_size == size
        fields = [(r["r_offset"], r["r_info_type"], r["r_addend"], name(r))
                  for r in obj.get_section_by_name(".rela"+code.name).iter_relocations()]
        if start in READERS:
            # Compare the expected message and trait object in the same object.
            data = list(obj.get_section_by_name(".rela"+code.name).iter_relocations())
            for index, target, length in [(0, 0x641d830, 16), (1, 0x641ae90, 32)]:
                sec = obj.get_section(symbols.get_symbol(data[index]["r_info_sym"])["st_shndx"])
                assert sec.data() == image[target:target+length]
                ptr, = obj.get_section_by_name(".rela"+sec.name).iter_relocations()
                assert ptr["r_info_type"] == 1 and ptr["r_addend"] == 0
                if index == 0:
                    assert ptr["r_offset"] == 0
                    string = obj.get_section(symbols.get_symbol(ptr["r_info_sym"])["st_shndx"])
                    assert string.data() == image[0x5ccdce:0x5ccdce+33]
                else:
                    assert ptr["r_offset"] == 24 and "8Expected3fmt" in name(ptr)
        if start in OUTER:
            base = OPERANDS[start][1]
            assert fields[1][2] == -4 and fields[3][2] == 896
            assert fields[1][3] == fields[3][3] == ".rodata."+sym.name
            assert OPERANDS[start][3] == base + 900
            jumps = list(obj.get_section_by_name(".rela.rodata."+sym.name).iter_relocations())
            assert len(jumps) == 243
            arms = []
            for i, r in enumerate(jumps):
                assert r["r_offset"] == 4*i and r["r_info_type"] == 2
                assert symbols.get_symbol(r["r_info_sym"])["st_shndx"] == sym["st_shndx"]
                part = 0 if i < 225 else 900
                offset = r["r_addend"] - (4*i - part)
                assert 0 <= offset < size
                arms.append(offset + start - (base + part))
            compiled = struct.pack("<243i", *arms)
            target = image[base:base+972]
            assert compiled == target
            for i in range(243):
                bad = bytearray(target)
                bad[4*i] ^= 1
                assert compiled != bad
            print(hex(start), "jump tables 225+18", hex(base), sha(compiled), "243 mutations rejected", flush=True)
            for index in (14, 24, 42, 46):
                r = list(obj.get_section_by_name(".rela"+code.name).iter_relocations())[index]
                data_sec = obj.get_section(symbols.get_symbol(r["r_info_sym"])["st_shndx"])
                va = OPERANDS[start][index]
                assert data_sec.data() == image[va:va+3] in (b"vks", b"hvs")
        pos, = [p-8 for p, r in refs.items() if name(r) == code.name]
        pc = refs[pos+8]
        assert (pc["r_info_type"], pc["r_addend"]) == (2, 0)
        t = frames[start]["fde"]
        assert f[pos+12:pos+17] == image[t+12:t+17]
        table = obj.get_section_by_name(".gcc_except_table."+sym.name)
        r = refs[pos+17]
        assert (name(r), r["r_info_type"], r["r_addend"]) == (table.name, 2, 0)
        at = frames[start]["lsda"]
        assert table.data_size == (168 if start in OUTER else 48 if start in READERS else 36) and image[at:at+table.data_size] == table.data(), table.data_size
        cfi = f[pos+21:pos+4+i32(f, pos)]
        actual = image[t+21:t+4+i32(image, t)]
        assert cfi == actual, (cfi.hex(), actual.hex())
        result[start] = sym.name, code.data(), fields, cfi.hex(), table.data().hex()
    if unit == "14":
        return result
    location, = {result[v][2][10][3] for v in READERS}
    unit = path.with_name(path.name.replace("cgu.00.", "cgu.15."))
    other = ELFFile(io.BytesIO(unit.read_bytes()))
    table = other.get_section_by_name(".symtab")
    loc, = table.get_symbol_by_name(location)
    sec = other.get_section(loc["st_shndx"])
    assert sec.data()[16:] == image[0x642c2c8:0x642c2d0]
    ptr, = other.get_section_by_name(".rela"+sec.name).iter_relocations()
    assert (ptr["r_offset"], ptr["r_info_type"], ptr["r_addend"]) == (0, 1, 0)
    file = other.get_section(table.get_symbol(ptr["r_info_sym"])["st_shndx"]).data()
    assert file.rstrip(b"\0").endswith(b"serde_core-1.0.229/src/de/value.rs")
    print("Equal expected string, vtable header, Expected::fmt at +24, location 1096:17, paths differ", flush=True)
    return result


def extract(directory, image, frames):
    return (extract_unit(directory, image, frames, "00")
            | extract_unit(directory, image, frames, "14"))


def main():
    assert __debug__ and Path.cwd() == ROOT
    image = Path("artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == SHA
    print("RE-001 #3906 #115", SHA, "pyelftools", elftools.__version__, "Python", sys.version.split()[0], flush=True)
    print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip(), flush=True)
    assert Path(sys.argv[2]).resolve() != Path(sys.argv[3]).resolve()
    model = Path(sys.argv[1])
    for p in ("Cargo.lock", "Cargo.toml", "b/src/main.rs", "l/src/lib.rs", "u/src/lib.rs"):
        print(p, sha((model/p).read_bytes()), flush=True)
    elf = ELFFile(io.BytesIO(image))
    text = elf.get_section_by_name(".text")
    assert text["sh_addr"] - text["sh_offset"] == 4096
    frames = {f["start"]: f for f in eh_frame_records(image)[1]}
    relative = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8}
    assert relative[0x64df4c0] == 0x1680cab and relative[0x64df4a0] == 0x635de30
    assert relative[0x64df520] == 0x1681da0 and relative[0x641cea8] == 0x5c4f180
    assert relative[0x641f830] == 0x5ccdce and relative[0x642e2b8] == 0x4366e1
    assert image[0x5ccdce:0x5ccdce+33] == b"struct ValueState with 2 elements"
    assert struct.unpack_from("<QQ", image, 0x641d830) == (0, 33)
    assert struct.unpack_from("<QQQQ", image, 0x641ae90) == (0, 16, 8, 0)
    assert struct.unpack_from("<QQII", image, 0x642c2b8) == (0, 64, 1096, 17)
    assert image[0x4366e1:0x4366e1+64].rstrip(b"\0").endswith(b"serde_core/src/de/value.rs")
    plt = 0x63f0a50
    assert image[plt-4096:plt-4094] == b"\xff\x25"
    resume, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations()
               if r["r_offset"] == plt+6+i32(image, plt-4094)]
    assert resume["r_info_type"] == 7
    assert elf.get_section_by_name(".dynsym").get_symbol(resume["r_info_sym"]).name == "_Unwind_Resume"
    a, b = (extract(d, image, frames) for d in sys.argv[2:4])
    assert a == b and len(set(r[0] for r in a.values())) == len(CASES)
    bindings = {}
    bodies, records = b"", []
    for start, size in CASES.items():
        end = start + size
        if start in OUTER:
            caller, call, _, reader = OUTER[start]
        elif start in READERS:
            caller, call, first, second, key, value = READERS[start]
        else:
            caller, call, _, reader, tree, cleanup = DROPS[start]
            if start == 0x2304d10:
                # The owned pair is walked at a stride of 96 on both paths.
                for off in (0x29, 0x89):
                    assert image[caller-4096+off] == 96
                assert image[0x2305bed-4096] == 232
                assert 0x2305bf2+i32(image, 0x2305bee-4096) == start
            else:
                assert READERS[reader][0] == caller
        assert text["sh_addr"] <= start < end <= text["sh_addr"]+text.data_size
        frame = frames[start]
        assert frame["end"] == end and caller <= call <= frames[caller]["end"]-5
        assert image[call-4096] == 232 and call+5+i32(image, call-4095) == start
        print(f"{caller:#x} at {call:#x} -> {start:#x}..{end:#x}", frame, flush=True)
        name, code, fields, cfi, table = a[start]
        target = image[start-4096:end-4096]
        rels, refs = [], []
        print("Two equal builds", sha(code), name, flush=True)
        print("equal CFI", cfi, "equal LSDA", table, flush=True)
        if start in OUTER:
            edges = OPERANDS[start]
            assert len(fields) == 76
            assert fields[21][3] == ".text." + a[reader][0] and edges[21] == reader
            assert start + fields[21][0] - 1 == READERS[reader][1]
            assert "4Rows" in fields[6][3] and "4Rows" in fields[7][3]
            assert fields[7][3] == fields[8][3] and fields[6][3] == fields[22][3]
            tags = ["any_inner" if i in (1, 3, 6, 7, 8, 22) else "visit_seq" if i == 21 else "operand"
                    for i in range(len(fields))]
        elif start in READERS:
            edges = destinations(first, second, value == "Signature")
            tags = ["anon", "anon", "invalid_length", "visit_u8", "visit_u8", "_rjem_sdallocx",
                    "anon", "anon", "invalid_length", "dying_next", "anon", "panic_const_add_overflow",
                    "anon", "panic_const_add_overflow", "drop_in_place", "_Unwind_Resume", "panic_in_cleanup"]
            assert "9Validator" in fields[3][3] and key in fields[4][3]
        else:
            edges = [0x64df4a0, 0x24444f0 if reader == 0x1875770 else 0x244be40, tree]
            tags = ["_rjem_sdallocx", "dying_next", "4Drop4drop"]
            if size != 255:
                edges.append(0x64df4a0)
                tags.append("_rjem_sdallocx")
            edges.extend([cleanup, 0x63f0a50, 0x64df4c0])
            tags.extend(["drop_in_place" if size != 255 else "4Drop4drop", "_Unwind_Resume", "panic_in_cleanup"])
        for (off, kind, add, symbol), dest, tag in zip(fields, edges, tags, strict=True):
            if start in OUTER:
                assert add == (896 if off == 0xef else -4)
                assert kind in (2, 4, 9) and symbol and (tag == "operand" or tag in symbol)
                if kind == 2:
                    assert dest in frames or dest < text["sh_addr"] or 0x6410000 <= dest < 0x6420000
            else:
                assert add == -4 and tag in symbol
                assert kind == (2 if tag == "anon" else 9 if dest in relative else 4)
            assert bindings.setdefault(symbol, dest - add - 4) == dest - add - 4
            resolved = relative[dest] if kind == 9 else dest
            assert kind == 2 or resolved in frames or resolved == plt
            print(f"+{off:#x} kind {kind} {add} {tag} -> {dest:#x} resolves {resolved:#x}", flush=True)
            rels.append(dict(offset=off, width=4, kind=kind, addend=add))
            refs.append(dict(symbol=symbol, destination=dest, resolved=resolved))

        spans = list(zip([0]+[o+4 for o, *_ in fields], [o for o, *_ in fields]+[size]))
        def matches(data):
            return (len(data) == size and all(data[l:r] == code[l:r] for l, r in spans)
                    and all(start+o+4+i32(data, o) == dest
                            for (o, *_), dest in zip(fields, edges, strict=True)))

        assert matches(target) and not matches(target[:-1]) and not matches(target+b"\0")
        assert not matches(image[start-4095:end-4095])
        if start in READERS:
            # A different visit_u8 target survives a relocation mask alone.
            other = next(case[3] for case in READERS.values() if case[3] != second)
            off = fields[4][0]
            wrong = bytearray(target)
            struct.pack_into("<i", wrong, off, other - (start + off + 4))
            assert compare(code, wrong, rels)["relocation_qualified"] and not matches(wrong)
            print("Rejected alternate second visitor", hex(other), flush=True)
        for i in range(8*len(code)):
            bad = bytearray(target)
            bad[i//8] ^= 1 << (i%8)
            assert not matches(bad)
        stats = compare(code, target, rels)
        print("Rejected length +/-1, shift and", 8*len(code), "single-bit mutations", stats, flush=True)
        assert stats["relocation_qualified"]
        records.append(dict(start=start, end=end, caller=caller, call=call, frame=frame,
                            model=(f"rmp-serde 1.3.0 any_inner for {model_type(start)}" if start in OUTER
                                   else f"{model_type(start)}::visit_seq over copied bytes" if start in READERS
                                   else f"core::ptr::drop_in_place<{model_type(start)}>"), symbol=name,
                            source_offset=len(bodies), source_body_sha256=sha(code),
                            target_body_sha256=sha(target), relocations=rels, references=refs,
                            cfi=cfi, lsda=table, comparison=stats))
        bodies += code
    info = json.dumps(dict(target_sha256=SHA, records=records), indent=2)+"\n"
    for name, data in [("census.json", info.encode()), ("bodies.bin", bodies)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(data)
        assert (PACKET/name).read_bytes() == data
        print(name, sha(data), flush=True)


if __name__ == "__main__":
    main()
