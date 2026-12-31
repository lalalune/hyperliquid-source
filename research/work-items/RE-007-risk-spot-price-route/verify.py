"""RE-007 #3916 spot price selection. Preserve and explain a partial match."""
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import subprocess as sp
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from byte_progress import compare
from spot_object_witness import witnesses, verify_report

PACKET = Path(__file__).resolve().parent.relative_to(Path.cwd())
NODE = Path("artifacts/node/115/hl-node")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x3bf61d0, 0x3bf6514
DEST = [0x47172c0, 0x3ed2180] * 2 + [0x47172c0, 0x3ed2b10, 0x64e4e90,
        0x64e4e90, 0x3c201e0, 0x64768d8, 0x64df830] + [
        0x6476678, 0x64df620] * 2 + [0x6493b30, 0x64df620] * 2
DIFF = [0x1bf, 0x1c3, 0x1d0, 0x1dc, 0x1e1, 0x25f, 0x26f, 0x270, 0x274,
        0x275, 0x279, 0x282, 0x288]


# Original records.json and the compiler definitions observed at two roots.
REPORT_SHA = '9ccafe715e5414421f4cbfe3ad980d67a12942941df0d9f3efa924d26000c13f'
HELPERS = {
    99: ('17h188ecb07aa4495afE',
          '3885f83d44bcb85a1e2f42c0e2d791ca3c776420c76e25eda9858f18e6fb7425',
          '402e5ff36611639dc7b1934fa3b2fde3528e060662d176f197e76cd97c3ae8fc'),
    115: ('17h903b5f73dad4b455E',
           '9b513b53586a48abd7850782e3686c1c3d9cff170dc4e47387a7cc28362c7ae6',
           'd9a39ffb6a1b20538bd7e22ec4aff1684102c70208699aee8e3ade7ee5f03fa0'),
    392: ('17h26d4dd95bb251a46E',
           'feb74ae230711d0b173ee1a353f53ae101f4a5bcccad31e93ba5a83340c6d6c8',
           'd9a39ffb6a1b20538bd7e22ec4aff1684102c70208699aee8e3ade7ee5f03fa0'),
}
HELPERS[240] = HELPERS[376] = HELPERS[99]
HELPERS[256] = HELPERS[115]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unwind(path, va):
    key = f" pc={va:016x}..{va+END-START:016x}"
    with sp.Popen(["readelf", "-wF", path], stdout=sp.PIPE, text=True) as p:
        for line in p.stdout:
            if key in line:
                break
        else:
            raise ValueError(key)
        rows = [next(p.stdout).split()]
        for line in p.stdout:
            fields = line.split()
            if not fields:
                break
            rows.append([int(fields[0], 16)-va, *fields[1:]])
        p.stdout.close()
    return rows


def build():
    with tempfile.TemporaryDirectory(dir="work") as out:
        sp.run(["bash", PACKET / "build.sh", out], check=True)
        path = Path(out) / "main.o"
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        sym, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
                if s["st_info"]["type"] == "STT_FUNC" and "5route17" in s.name]
        sec = obj.get_section(sym["st_shndx"])
        assert sym["st_value"] == 0 and sym["st_size"] == sec.data_size == END-START
        rela = obj.get_section_by_name(".rela" + sec.name)
        tab = obj.get_section(rela["sh_link"])
        fields = []
        for rel in rela.iter_relocations():
            label = tab.get_symbol(rel["r_info_sym"])
            name = label.name or obj.get_section(label["st_shndx"]).name
            fields.append(dict(offset=rel["r_offset"], kind=rel["r_info_type"],
                               width=4, addend=rel["r_addend"], symbol=name))
        return sec.data(), fields, unwind(path, 0), witnesses([obj], obj, sec, HELPERS)


def check(body, target, fields):
    result = compare(body, target, fields)
    assert result["non_relocation_difference_offsets"] == DIFF
    assert not result["relocation_qualified"]
    bindings = {}
    for f, address in zip(fields, DEST, strict=True):
        i = f["offset"]
        assert f["addend"] == -4 and body[i:i+4] == bytes(4)
        assert START + i + 4 + struct.unpack_from("<i", target, i)[0] == address
        assert bindings.setdefault(f["symbol"], address) == address
    return result


def main():
    assert __debug__
    data = NODE.read_bytes()
    assert sha(data) == DIGEST
    elf = ELFFile(io.BytesIO(data))

    def read(va, length):
        pos, = elf.address_offsets(va, length)
        return data[pos:pos+length]

    target = read(START, END-START)
    print("RE-007", DIGEST, "capstone", capstone.__version__, flush=True)
    built = build()
    assert built == build()
    body, fields, rows, helpers = built
    assert len(rows) > 1 and rows == unwind(NODE, START)
    print("Two builds identical, equal CFI rows", len(rows)-1)
    dynamic = sp.check_output(["readelf", "-Wr", NODE], text=True)
    for slot, va in [(0x64e78d0, START), (0x64e4e90, 0x3c11570),
                     (0x64df620, 0x1680cbf), (0x64df830, 0x1680c10),
                     (0x64768d8, 0x432b6f), (0x6476678, 0x432b6f), (0x6493b30, 0x449ca9)]:
        assert re.search(fr"^{slot:016x} +0+8 +R_X86_64_RELATIVE +{va:x}$", dynamic, re.M)
    for va, length, line, col in [(0x64768d8,19,119,33), (0x6476678,19,590,25),
                                  (0x6493b30,57,762,26)]:
        assert struct.unpack("<QQII", read(va,24)) == (0,length,line,col)
    assert read(0x432b6f, 19) == b"l1/src/spot_meta.rs"
    assert read(0x449ca9, 57).endswith(b"indexmap/src/map.rs")
    load = read(0x3bf4db2, 7)
    assert load[:3] == bytes.fromhex("4c8b2d") and 0x3bf4db9 + struct.unpack("<i", load[3:])[0] == 0x64e78d0
    assert read(0x3bf4e3b, 3) == bytes.fromhex("41ffd5")
    result = check(body, target, fields)
    print(result)
    for label, pos in [("entry",0), ("call destination",99), ("exit",835)]:
        bad = bytearray(target)
        bad[pos] ^= 1
        try:
            check(body, bad, fields)
        except AssertionError:
            print("rejected", label)
        else:
            raise ValueError(label)
    assert compare(body, read(START+1, len(body)), fields)["non_relocation_difference_offsets"] != DIFF
    print("rejected shifted extent")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    instructions = list(decoder.disasm(body, START))
    assert sum(i.size for i in instructions) == len(body)
    for i, j in zip(instructions, decoder.disasm(target, START), strict=True):
        assert (i.address, i.size, i.mnemonic) == (j.address, j.size, j.mnemonic)
        if any(i.address <= START + off < i.address + i.size for off in DIFF):
            print(hex(i.address), i.mnemonic, i.op_str, "target", j.op_str)
            assert i.op_str.replace("r8","TEMP").replace("r9","r8").replace("TEMP","r9") == j.op_str
    print("same mnemonic and length", len(instructions), "instructions")
    record = dict(start=START, end=END, target_sha256=DIGEST, source_offset=0,
                  source_body_sha256=sha(body), target_body_sha256=sha(target),
                  cfi=rows, relocations=fields, destinations=list(map(hex, DEST)), comparison=result)
    record = verify_report(record, helpers, HELPERS, REPORT_SHA)
    for filename, payload in [("route.bin",body), ("records.json",(json.dumps(record,indent=2, sort_keys=True)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (PACKET / filename).write_bytes(payload)
        assert (PACKET / filename).read_bytes() == payload
        print(sha(payload), filename)


if __name__ == "__main__":
    main()
