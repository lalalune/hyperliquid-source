"""Run from repository root. Only the packet's independent Rust program runs."""
import csv
import hashlib
import io
from pathlib import Path
import platform
import struct
import subprocess
import tempfile

import blake3
import capstone as cs
from elftools.elf.elffile import ELFFile
import msgpack

PACKET = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENDS = {0x59ed8f0: 0x59edc46, 0x5484670: 0x54848d5, 0x452aab0: 0x452aeb9,
        0x457cf60: 0x457d46f, 0x38d2920: 0x38d2af8, 0x41d4610: 0x41d4864,
        0x1506e40: 0x150767e, 0x1507680: 0x1507e78}
SLOTS = {0x64e7820: 0x41c5140, 0x64df510: 0x160b3a0, 0x64df518: 0x160bcd0,
         0x64e4d08: 0x2eabb50, 0x64e0ad0: 0x1506e40, 0x64e0af0: 0x1507680}


def static():
    data = Path("artifacts/node/115/hl-node").read_bytes()
    assert hashlib.sha256(data).hexdigest() == SHA
    elf = ELFFile(io.BytesIO(data))
    print("Linux x86-64 #115", SHA)
    text = elf.get_section_by_name(".text")
    frames = elf.get_section_by_name(".eh_frame")
    rel = elf.get_section_by_name(".rela.dyn")
    assert rel["sh_entsize"] == 24
    assert {s: a for s, t, a in struct.iter_unpack("<QQq", rel.data())
            if s in SLOTS and t == 8} == SLOTS
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True
    code = {}
    with open("work/index/node-115-fde.tsv") as f:
        for row in csv.DictReader(f, delimiter="\t"):
            start = int(row["start_va"], 16)
            if start not in ENDS:
                continue
            va = int(row["fde_va"], 16)
            off = frames["sh_offset"] + va - frames["sh_addr"]
            length, back, delta, size = struct.unpack_from("<IIiI", data, off)
            assert length >= 12 and va + 4 - back == int(row["cie_va"], 16)
            assert va + 8 + delta == start and start + size == ENDS[start] == int(row["end_va"], 16)
            pos = text["sh_offset"] + start - text["sh_addr"]
            buf = data[pos:pos+size]
            ins = list(dis.disasm(buf, start))
            assert sum(i.size for i in ins) == size
            code.update((i.address, i) for i in ins)
            print(f"FDE {va:x} {start:x}..{start+size:x} bytes={size}")
    assert ENDS.keys() <= code.keys()

    def path(start, last, taken=()):
        # Selected intraprocedural path. Calls return normally, except at endpoints.
        pc = start
        seen = set()
        while True:
            assert pc not in seen
            seen.add(pc)
            i = code[pc]
            if pc == last:
                return seen
            assert i.mnemonic not in ("ret", "ud2")
            if i.group(cs.CS_GRP_JUMP):
                dest = i.operands[0].imm
                assert dest in code
                if pc in taken or i.mnemonic == "jmp":
                    pc = dest
                    continue
            pc += i.size

    normal = path(0x59ed8f0, 0x59edb01)
    for branch, absent in [(0x59ed9f8, 0x59eda31), (0x59eda6e, 0x59eda86),
                           (0x59eda8e, 0x59eda94)]:
        fail = path(0x59ed8f0, 0x59edbf0, [branch])
        assert branch in fail and absent not in fail and absent in normal
    assert code[0x59edbf0].mnemonic == "ud2"
    normal |= path(0x5484670, 0x5484826, [0x5484702])
    normal |= path(0x452aab0, 0x452ac61, [0x452aae9, 0x452ab46])
    normal |= path(0x457cf60, 0x457d19a)
    normal |= path(0x38d2920, 0x38d2a5b)
    normal |= path(0x41d4610, 0x41d47a4, [0x41d46c6])
    for line in (PACKET / "anchors.txt").read_text().splitlines():
        addr, expected = line.split(" ", 1)
        pc = int(addr, 16)
        assert pc in normal
        i = code[pc]
        actual = i.mnemonic + " " + i.op_str
        if "rip +" in actual:
            actual = f"{i.mnemonic} slot {pc+i.size+i.disp:x}"
        assert actual == expected, (addr, actual, expected)
    print("checked anchors", len((PACKET / "anchors.txt").read_text().splitlines()),
          "relative slots", len(SLOTS), "restart failure paths 3 -> 59edbf0")


def replay(root):
    build = root / "build"
    subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--offline", "--locked", "-j2",
                    "--manifest-path", "src/node115-abci/Cargo.toml", "--target-dir", build], check=True)
    deps = build / "debug/deps"
    lib, = deps.glob("libnode115_abci_blake3-*.rlib")
    exe = root / "join"
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", PACKET / "join.rs",
                    "-L", f"dependency={deps}", "--extern", f"node115_abci={deps.parent}/libnode115_abci.rlib",
                    "--extern", f"node115_abci_blake3={lib}", "-o", exe], check=True)

    def run(mode):
        return subprocess.check_output([exe, mode], cwd=root, text=True).strip()

    def digest(buf):
        return blake3.blake3(buf).digest()

    raw = digest(msgpack.packb("0x" + bytes(range(32)).hex()))
    span = msgpack.packb({"height": 10000})
    linked = digest(digest(span) + raw)
    def vote(h):
        return digest(msgpack.packb([h, "0x" + linked.hex()])).hex()

    record = run("record")
    print(record)
    assert record == f"record 9999/500 -> 10000/501 raw={raw.hex()} linked={linked.hex()}"
    row = struct.pack("<Q", 10000) + linked
    assert (root / "row").read_bytes() == row and (root / "span").read_bytes() == span
    good = run("check")
    print(good)
    assert good == (f"restart 10000/501 vote={vote(10000)} next_height={vote(10001)} "
                    "raw_substitution=stop first_zero=stop second_zero=stop")
    for name, original, indices in [("row", row, range(8, 40)), ("span", span, [len(span)-1])]:
        for index in indices:
            damaged = bytearray(original)
            damaged[index] ^= 1
            (root / name).write_bytes(damaged)
            assert run("check") == "restart mismatch"
        (root / name).write_bytes(original)
        print(name, "on-disk single-byte mismatches", len(indices))
    assert run("check") == good
    print("restored files passed again")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    print("Python", platform.python_version(), "capstone", cs.__version__,
          "blake3", blake3.__version__, "msgpack", msgpack.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
    static()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        replay(Path(tmp).resolve())
