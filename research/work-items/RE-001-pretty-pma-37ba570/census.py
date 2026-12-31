"""RE-001 #3906. Check the pretty pma field and its signed decimal writer."""
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
spec = importlib.util.spec_from_file_location(
    "formatted", Path("research/work-items/RE-001-node115-l1map-formatted-entries/census.py"))
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
sha = base.sha
WINDOW_PREFIX = "node115-pretty-pma-37ba570-"
ROOT, END, PARENT, SITE = 0x37ba570, 0x37ba631, 0x3699620, 0x36997f9
INTEGER = 0x41d5380
RESERVE = (4, "do_reserve_and_handle", 0x43bd910)
DIGITS = (2, ".rodata.", 0x7c9625)
ITOA = (2, ".data.rel.ro.", 0x6484180)
WRITER = [(2, ".rodata.", 0x79c5d0), (4, "serialize_key", 0x4713ba0),
          (4, "write_i64", INTEGER), (9, "syntax", 0x64e0b08), (2, ".rodata.", 0x7db8e6),
          (2, ".data.rel.ro.", 0x6493ad0), (9, "5panic", 0x64df730), RESERVE]
NUMBER = [DIGITS, DIGITS, DIGITS, (9, "memcpy", 0x64df508), RESERVE,
          ITOA, (9, "sub_overflow", 0x64df848), ITOA, (9, "add_overflow", 0x64df520)]
STRINGS = {0x79c5d0: b"pma", 0x7db8e6: b"internal error: entered unreachable code",
           0x7c9625: "".join(f"{i:02d}" for i in range(100)).encode()}
LOCATIONS = {0x6493ad0: (664, 42), 0x6484180: (224, 1)}
SLOTS = {0x64df520: 0x1681da0, 0x64df730: 0x1680e60, 0x64df848: 0x1681e40, 0x64e0b08: 0x5c54800}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def function(obj, suffix):
    sym, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] and suffix in s.name]
    sec = obj.get_section(sym["st_shndx"])
    assert sym["st_value"] == 0 and sym["st_size"] == sec.data_size
    assert sec.name == ".text." + sym.name
    return sym, sec


def inspect(obj, addr, suffix, roles, read, frames, dyn):
    sym, sec = function(obj, suffix)
    frame = frames[addr]
    assert frame["lsda"] is None
    code = sec.data()
    target = read(addr, frame["end"] - addr)
    fields, names = base.extract(obj, sec, roles, read)
    dests = [d for _, _, d in roles]
    ins = list(md.disasm(target, addr))
    assert sum(i.size for i in ins) == len(target)
    # Every field is the final disp32 or direct rel32 of a decoded instruction.
    ends = {i.address + i.size - addr - 4: i for i in ins}
    refs, locations, helpers = {}, [], {}
    table = obj.get_section_by_name(".symtab")
    rels = obj.get_section_by_name(".rela" + sec.name).iter_relocations()
    for field, d, r in zip(fields, dests, rels, strict=True):
        i = ends[field["offset"]]
        if field["kind"] == 4:
            assert i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm == d
        else:
            assert i.disp_size == 4 and i.mnemonic in ("lea", "mov", "call")
            assert i.operands[-1].mem.base == capstone.x86.X86_REG_RIP
            assert i.address + i.size + i.disp == d
        ref = table.get_symbol(r["r_info_sym"])
        if field["kind"] == 9:
            continue
        data = obj.get_section(ref["st_shndx"])
        assert ref["st_value"] == 0
        value = data.data()
        if d in STRINGS:
            assert value == STRINGS[d] == read(d, len(value))
            refs[d] = value.decode()
        elif d in LOCATIONS:
            loc = read(d, 24)
            assert struct.unpack_from("<II", loc, 16) == LOCATIONS[d]
            assert dyn[d][0] == 8
            path = read(dyn[d][1], struct.unpack_from("<Q", loc, 8)[0])
            assert path.endswith(b"/z_vendor/serde_json/src/ser.rs" if d == 0x6493ad0 else b"/z_vendor/itoa/src/lib.rs")
            inner, = obj.get_section_by_name(".rela" + data.name).iter_relocations()
            assert (inner["r_offset"], inner["r_info_type"]) == (0, 1)
            file_ref = table.get_symbol(inner["r_info_sym"])
            start = file_ref["st_value"] + inner["r_addend"]
            size, = struct.unpack_from("<Q", value, 8)
            src = obj.get_section(file_ref["st_shndx"]).data()[start:start+size]
            assert src in (b"z_vendor/serde_json/src/ser.rs", b"src/node115-risk-question-entry/vendor/itoa-1.0.11/src/lib.rs"), src
            assert value[16:24] == loc[16:24]
            assert struct.unpack_from("<Q", value, 8)[0] == len(src)
            locations.append(dict(address=d, source=value.hex(), target=loc.hex(),
                                  source_path_sha256=sha(src), target_path_sha256=sha(path)))
        else:
            assert field["kind"] == 4 and data.name.startswith(".text.")
            other = read(d, frames[d]["end"] - d)
            helpers[d] = dict(lengths=[len(value), len(other)], hashes=[sha(value), sha(other)])

    def accepts(buf, start=addr):
        return base.equal(start, buf, code, fields, dests)

    assert accepts(target) and not accepts(target[:-1]) and not accepts(target + b"\0")
    assert not accepts(read(addr-1, len(code))) and not accepts(read(addr+1, len(code)))
    for n in range(len(code)):
        bad = bytearray(target)
        bad[n] ^= 1
        assert not accepts(bad)
    if addr == ROOT:
        assert any(i.address == 0x37ba5b6 and i.operands[-1].imm == 0x203a for i in ins)
        assert ends[91].address == 0x37ba5ca
    raw = sum(x == y for x, y in zip(code, target))
    print(hex(addr), len(code), "raw", raw, "outside", len(code)-4*len(fields), "fields", len(fields), flush=True)
    print("related lengths", [(hex(k), v["lengths"]) for k, v in helpers.items()], flush=True)
    return dict(start=addr, end=frame["end"], frame=frame, symbol=sym.name, raw_target=target.hex(),
                source_body_sha256=sha(code), target_body_sha256=sha(target), raw_equal=raw,
                outside=len(code)-4*len(fields), relocations=fields, symbols=names, destinations=dests,
                helpers=helpers, locations=locations, strings=refs, unwind=base.unwind(obj, sym, frame, read))


def build_delta(records, bodies_sha, census_sha):
    row, = records
    src, doc = str(HERE/"bodies.bin"), str(HERE/"census.json")
    w = dict(id=WINDOW_PREFIX+"writer", target="node115", component="foundation",
             dependency="vendored-crates", label="serde_json PrettyFormatter serialize_field for pma, i64 value",
             start=ROOT, end=row["end"], target_body_sha256=row["target_body_sha256"],
             source=dict(path=src, encoding="binary", offset=0, length=193, body_sha256=row["source_body_sha256"]),
             source_kind="Rust 1.95.0 serde_json pretty writer",
             boundary_basis="Caller and complete FDE, STT_FUNC, actual relocations, CFI, no LSDA",
             evidence=doc, relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={src: bodies_sha, doc: census_sha})


def main():
    if not __debug__:
        raise SystemExit("Assertions required")
    sys.path.insert(0, "tools")
    from fde_extents import eh_frame_records
    a, b = map(Path, sys.argv[1:3])
    assert a.resolve() != b.resolve() and sys.argv[3:] in ([], ["--write"])
    image = Path("artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == base.SHA
    print(base.SHA, sys.version.split()[0], capstone.__version__, elftools.__version__, flush=True)
    elf = ELFFile(io.BytesIO(image))
    frames = {r["start"]: r for r in eh_frame_records(image)[1]}

    def read(addr, size):
        off, = elf.address_offsets(addr, size)
        return image[off:off+size]

    assert frames[ROOT]["end"] == END and frames[PARENT]["end"] == 0x3699a8e
    assert frames[INTEGER]["end"] == INTEGER + 474
    pc = {i.address: i for i in md.disasm(read(PARENT, frames[PARENT]["end"]-PARENT), PARENT)}
    assert pc[SITE].mnemonic == "call" and pc[SITE].op_str == hex(ROOT)
    assert pc[0x36997ed].mnemonic == "mov" and pc[0x36997ed].op_str == "rsi, qword ptr [rbx + 0x128]"
    # Retain the different calling convention of the published partial candidate.
    old = (Path("research/work-items/RE-010-p15-bookflags-abci-copy/bodies.bin")
           .read_bytes()[1789:1789+1134])
    assert sha(old) == "4a9ea39dd0dab8fc126b632c43d67c3c51e2bd970604cbde4cf798ec5216dec5"
    assert old[461:468] == bytes.fromhex("488db328010000")
    assert read(PARENT+461, 7) == bytes.fromhex("488bb328010000")
    print("partial caller +461", old[461:468].hex(), "target", read(PARENT+461, 7).hex(), flush=True)
    print(hex(SITE), pc[SITE].bytes.hex(), "calls", hex(ROOT), flush=True)
    dyn = {d: (i, v) for d, i, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())}
    for slot, dest in SLOTS.items():
        assert dyn[slot] == (8, dest) and dest in frames
    info, addend = dyn[0x64df508]
    assert info & 0xffffffff == 6 and addend == 0
    assert elf.get_section_by_name(".dynsym").get_symbol(info >> 32).name == "memcpy"

    def build(name):
        left, right = a/name, b/name
        assert not left.samefile(right) and left.read_bytes() == right.read_bytes()
        print(name, sha(left.read_bytes()), "two builds identical", flush=True)
        obj = ELFFile(io.BytesIO(left.read_bytes()))
        assert obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64"
        return obj, function(obj, "3pma3pma")[1].data()

    _, control = build("control.o")
    obj, code = build("inline.o")
    assert len(control) == 170 and len(code) == 193
    print("default invalid_raw_value control", len(control), sha(control), "extent mismatch", flush=True)
    row = inspect(obj, ROOT, "3pma3pma", WRITER, read, frames, dyn)
    number = inspect(obj, INTEGER, "write_i64", NUMBER, read, frames, dyn)
    number["raw_source"] = function(obj, "write_i64")[1].data().hex()
    assert row["helpers"][INTEGER]["hashes"][0] == number["source_body_sha256"]
    assert sha(read(INTEGER, 474)) == "382162eb7b773292dee6f039a35626e0bfa1ce2a0bb9d944176fc1634f3d143a"
    assert row["symbols"][-1] == number["symbols"][4]
    print("verified shifts +/-1, short/long, 193+474 single-byte changes", flush=True)
    row.update(source_offset=0, caller=frames[PARENT], site=SITE, call=read(SITE, 5).hex(),
               prior_load=old[461:468].hex(), control=control.hex(), load=pc[0x36997ed].bytes.hex())
    doc = dict(target_sha256=base.SHA, records=[row], integer_helper=number, got=SLOTS)
    for filename, data in [("bodies.bin", code), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[3:]:
            (HERE/filename).write_bytes(data)
        assert (HERE/filename).read_bytes() == data
        print(filename, sha(data), flush=True)


if __name__ == "__main__":
    main()
