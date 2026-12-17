"""Static LSDA and cleanup CFG comparison. Only the Rust probe runs."""
import hashlib
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile

import capstone as cs

HERE = Path(__file__).resolve().parent
SOURCE = Path("src/node115-owned-db-open")
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = 0x4524660
assert __debug__
image = NODE.read_bytes()
assert hashlib.sha256(image).hexdigest() == SHA
print("RE-009 node115", SHA, sys.version.split()[0], cs.__version__)
print(sp.check_output(["rustc", "-Vv"], text=True).strip())
print(sp.check_output(["readelf", "--version"], text=True).splitlines()[0])
slots = {int(a, 16): int(d, 16) for line in sp.check_output(
    ["readelf", "-Wr", NODE], text=True).splitlines()
    if "R_X86_64_RELATIVE " in line for a, _, _, d in [line.split()]}


def tables(raw):
    f = 0x12aa484
    _, delta, rel, size, aug, off = struct.unpack_from("<IIiIBi", raw, f)
    cie = f + 4 - delta
    assert cie == 0x103d604 and raw[cie+23:cie+25] == b"\x1b\x1b"
    assert f + 8 + rel == BASE and size == 1147 and aug == 4
    lsda = f + 17 + off
    assert lsda == 0x33deb0 and raw[lsda:lsda+4] == bytes.fromhex("ff9b5d01")
    p = lsda + 5
    end = p + raw[p-1]

    def uleb():
        nonlocal p
        value = 0
        for shift in range(0, 64, 7):
            assert p < end
            byte = raw[p]
            p += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("ULEB overflow")

    rows = []
    while p < end:
        start, length, pad, action = [uleb() for _ in range(4)]
        rows.append((BASE+start, BASE+start+length, BASE+pad if pad else 0, action))
    return rows


def decode(raw):
    body = raw[BASE-4096:BASE-4096+1147]
    code = {i.address: i for i in cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64).disasm(body, BASE)}
    assert sum(i.size for i in code.values()) == 1147
    return code


def destination(i):
    if i.op_str.startswith("0x"):
        return int(i.op_str, 16)
    slot = i.address + i.size + int.from_bytes(i.bytes[-4:], "little", signed=True)
    return slots[slot]


def trace(rows, code, site, capacity):
    # Follow the non-final refcount edge. Last-reference calls belong to release.
    [(pc, action)] = [(p, a) for lo, hi, p, a in rows if lo <= site < hi]
    assert pc and not action and code[site].mnemonic == "call"
    # sete bpl after cache creation, sete r13b after options creation.
    owner = site in (0x45249e7, 0x4524976)
    events = []
    for _ in range(60):
        i = code[pc]
        pc += i.size
        if i.mnemonic == "call":
            dest = destination(i)
            if dest == 0x63f0a50:
                return events
            events.append({0x635de30: "FreeError", 0x5d35930: "DestroyOptions",
                           0x4534ac0: "DropOptionsRecord", 0x5d35150: "DestroyUnsharedCache",
                           0x45346c0: "DropBlockOptions"}[dest])
        elif i.mnemonic == "lock dec":
            events.append({"qword ptr [rax]": "ReleaseCache",
                           "qword ptr [r12]": "ReleaseDirectory"}[i.op_str])
        elif i.mnemonic in ("jmp", "jne"):
            pc = destination(i)
        elif i.mnemonic == "je":
            if {0x4524a49: not capacity, 0x4524ab4: not owner}[i.address]:
                pc = destination(i)
        elif i.mnemonic == "mov" and i.op_str == "bpl, 1":
            owner = True
        else:
            assert i.mnemonic in ("mov", "test", "lea", "xor")
    raise ValueError("missing resume")


rows, code = tables(image), decode(image)
print("FDE", image[0x12aa484:0x12aa498].hex(), "LSDA", image[0x33deb0:0x33df14].hex())
for row in rows:
    print("range", *(hex(x) for x in row))
for i in code.values():
    if i.address >= 0x4524a08 or i.mnemonic in ("call", "sete", "jo") or i.address in (
            0x4524775, 0x4524803, 0x45248c9, 0x45249d3, 0x4524986, 0x4524990):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str,
              hex(destination(i)) if i.mnemonic == "call" else "-")
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp)/"libnode115_owned_db_open.rlib"
    exe = Path(tmp)/"probe"
    for level in ("0", "3"):
        rust = ["rustc", "--edition=2021", "-C", "opt-level="+level]
        sp.run(rust + ["--crate-type=rlib", "--crate-name=node115_owned_db_open",
                       SOURCE/"lib.rs", "-o", lib], check=True)
        sp.run(rust + [HERE/"probe.rs", "--extern", "node115_owned_db_open="+str(lib),
                       "-o", exe], check=True)
        lines = sp.check_output([exe], text=True).splitlines()
        assert len(lines) == 11
        for line in lines:
            print(level, line)
            name, steps = line.split("|")
            site = int(name.split()[0], 16)
            expected = trace(rows, code, site, "capacity: 0 " not in name)
            assert steps.split() == expected, expected

for pos, site in [(0x33deb8, 0x452470c), (0x4524ab4-4096, 0x4524976),
                  (0x4524a49-4096, 0x45249b4)]:
    changed = bytearray(image)
    changed[pos] ^= 1
    if site == 0x452470c:
        assert tables(changed)[0][2] not in code
    else:
        try:
            altered = trace(rows, decode(changed), site, True)
        except (AssertionError, KeyError):
            altered = None
        assert altered != trace(rows, code, site, True)
    print("rejected file offset", hex(pos))
