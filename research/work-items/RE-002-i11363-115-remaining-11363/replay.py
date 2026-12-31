"""From repository root, python3 -I -B research/work-items/RE-002-i11363-115-remaining-11363/replay.py"""
import hashlib
import json
import mmap
from pathlib import Path
import struct
import subprocess
import tempfile

import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
OLD = Path("research/work-items/RE-001-i3906-dec24-crit-msg-payload/records.json")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MESSAGE, LOCATION, SLOT = 0x465b3f, 0x63fc1e8, 0x64df730
SITE = 0x15448be
PATH = "base/src/crit_msg.rs"
FLAGS = ["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--emit=obj",
         "--crate-type=lib", "--edition=2021", "-O", PATH, "-o", "check.o"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def catalogue(message):
    # The source registry includes inline rows as well as shard rows.
    index = json.loads(Path("research/data-windows.json").read_text())
    overlaps = []
    count = 0
    for path in [None, *index["shards"]]:
        rows = (index if path is None else json.loads(Path(path).read_bytes()))
        for row in rows.get("data_windows", []):
            assert row["target"] == "node115"
            start = row["address"]
            end = start + row["size"]
            if start < MESSAGE + len(message) and MESSAGE < end:
                overlaps.append((path, row))
            count += 1
    assert len(overlaps) <= 1, "overlapping data registrations"
    if overlaps:
        shard, row = overlaps[0]
        assert shard == "research/data-windows/i11363-crit-msg-assertion.json"
        assert row["id"] == "node115-i11363-crit-msg-assertion-465b3f"
        assert row["section"] == ".rodata" and row["address"] == MESSAGE
        assert row["size"] == len(message) == 61
        assert row["source"]["body_sha256"] == row["target_body_sha256"] == sha(message)
    print("registry windows", count, "overlapping message", len(overlaps), flush=True)


def target():
    with NODE.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        assert sha(data) == SHA
        elf = ELFFile(f)

        def read(name, va, size):
            sec = elf.get_section_by_name(name)
            off = va - sec["sh_addr"]
            assert 0 <= off <= sec["sh_size"] - size
            start = sec["sh_offset"] + off
            return data[start:start + size]

        assert elf.get_section_by_name(".rodata")["sh_flags"] & 7 == 2
        # .eh_frame_hdr entry, then the actual pcrel sdata4 FDE.
        hdr = elf.get_section_by_name(".eh_frame_hdr")["sh_addr"]
        assert read(".eh_frame_hdr", hdr, 4).hex() == "011b033b"
        frame = 0x104facc
        entry = struct.pack("<ii", 0x15444d0 - hdr, frame - hdr)
        pos = elf.get_section_by_name(".eh_frame_hdr").data().index(entry)
        assert (pos - 12) % 8 == 0
        raw = read(".eh_frame", frame, 16)
        length, _, delta, extent = struct.unpack("<IIiI", raw)
        start = frame + 8 + delta
        assert (length, start, extent) == (80, 0x15444d0, 1211)
        assert start <= SITE and SITE + 25 <= start + extent
        print("FDE", hex(frame), raw.hex(), hex(start), hex(start + extent), flush=True)
        old = json.loads(OLD.read_text())["records"][0]
        assert sha(read(".text", start, extent)) == old["target_body_sha256"]
        operands = {x["offset"]: (x, y, z) for x, y, z in
                    zip(old["relocations"], old["operand_data"], old["destinations"])}
        msg = read(".rodata", MESSAGE, 61)
        loc = read(".data.rel.ro", LOCATION, 24)
        code = read(".text", SITE, 25)
        assert bytes.fromhex(operands[1009][1]["bytes"]) == msg
        prior = bytes.fromhex(operands[1016][1]["bytes"])
        assert operands[1016][2]["unchecked_data"] and prior != loc
        print("prior records", sha(OLD.read_bytes()), "message equal, unchecked Location", prior.hex(), flush=True)
        print("target message", msg.hex(), "Location", loc.hex(), "site", code.hex(), flush=True)
        rela = elf.get_section_by_name(".rela.dyn").data()
        refs = [(a, k, v) for a, k, v in struct.iter_unpack("<QQq", rela)
                if a in (LOCATION, SLOT)]
        assert sorted(refs) == [(LOCATION, 8, 0x43fea4), (SLOT, 8, 0x1680e60)]
        assert read(".rodata", 0x43fea4, 21) == PATH.encode() + bytes(1)
        assert operands[1027][2]["got"] == "0x1680e60"
        print("R_X86_64_RELATIVE", [(hex(a), hex(v)) for a, k, v in refs], flush=True)
        return msg, loc, code, operands[1027][0]["symbol"]


def build(folder, padding):
    source = folder / PATH
    source.parent.mkdir(parents=True)
    source.write_bytes(b"\n" * padding + (HERE / "probe.rs").read_bytes())
    subprocess.run(FLAGS, cwd=folder, check=True)
    obj = folder / "check.o"
    print("padding", padding, "object", sha(obj.read_bytes()), flush=True)
    with obj.open("rb") as f:
        elf = ELFFile(f)

        def relocations(section):
            rel = elf.get_section_by_name(".rela" + section.name)
            symbols = elf.get_section(rel["sh_link"])
            for r in rel.iter_relocations():
                sym = symbols.get_symbol(r["r_info_sym"])
                assert sym["st_value"] == 0
                yield r["r_offset"], r["r_info_type"], r["r_addend"], sym

        text = elf.get_section_by_name(".text.check")
        block = text.data()[0x15:]
        rows = list(relocations(text))
        fields = [(off - 0x15, kind, add) for off, kind, add, sym in rows]
        assert fields == [(3, 2, -4), (10, 2, -4), (21, 9, -4)]
        message, location = [elf.get_section(r[3]["st_shndx"]) for r in rows[:2]]
        assert message.name.startswith(".rodata.") and message["sh_flags"] & 7 == 2
        assert elf.get_section_by_name(".rela" + message.name) is None
        (file_ref,) = relocations(location)
        assert file_ref[:3] == (0, 1, 0)
        assert elf.get_section(file_ref[3]["st_shndx"]).data() == PATH.encode() + bytes(1)
        print("compiled", message.data().hex(), location.data().hex(), block.hex(), flush=True)
        print("fields", fields, "Location +0 R_X86_64_64", PATH, rows[2][3].name, flush=True)
        return message.data(), location.data(), block, rows[2][3].name, fields, sha(obj.read_bytes())


def compare(expected, result):
    msg, loc, code, panic = expected
    built, record, block, symbol, fields, _ = result
    assert built == msg, "message"
    assert record == loc, "Location"
    assert panic == symbol, "panic"
    placed = bytearray(block)
    for (offset, kind, add), dest in zip(fields, (MESSAGE, LOCATION, SLOT), strict=True):
        assert placed[offset:offset+4] == bytes(4)
        struct.pack_into("<i", placed, offset, dest + add - (SITE + offset))
    assert placed == code, "site"
    return placed.hex()


def main():
    if not __debug__:
        raise RuntimeError("requires assertions")
    print(HERE.name, SHA, "pyelftools", elftools.__version__, flush=True)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(), flush=True)
    print(*FLAGS, flush=True)
    expected = target()
    catalogue(expected[0])
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        good = build(root / "one", 636)
        assert good == build(root / "two", 636)
        print("placed", compare(expected, good), flush=True)
        bad_line = build(root / "shift", 637)
        for reason, bad in [
            ("Location", bad_line),
            ("message", (good[0][:-1], *good[1:])),
            ("message", (bytes([good[0][0] ^ 1]) + good[0][1:], *good[1:])),
            ("site", (*good[:4], [(3, 2, -3), *good[4][1:]], good[5])),
        ]:
            try:
                compare(expected, bad)
            except AssertionError as error:
                assert str(error) == reason
                print("rejected", reason, flush=True)
            else:
                raise AssertionError("accepted control")
    print("PASS message 61/61 raw, Location 24/24 raw plus path, site 25/25 placed", flush=True)


if __name__ == "__main__":
    main()
