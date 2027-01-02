"""RE-005 offline static projection and independent MessagePack comparison."""
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
from subprocess import check_output, run
import sys

import capstone as cs
import msgpack

packet = Path(__file__).resolve().parent
crate = Path("src/node115-signed-action-four-field")
work = Path("work/part-action-wire-01")
work.mkdir(parents=True, exist_ok=True)
elf = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(elf).hexdigest()
if not __debug__ or digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    sys.exit("requires assertions and authenticated node #115")
print("RE-005 #115", digest, "python", sys.version.split()[0], "capstone", cs.__version__, "msgpack", msgpack.version)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
# This build uses a zR CIE with PC-relative signed 32-bit initial locations.
cie = 0xca6ed8
assert elf[cie+8:cie+17] == bytes.fromhex("017a5200017810011b")
for fde, start, end in [(0xd52b1c, 0x2755c50, 0x275611c),
                        (0xd84b90, 0x2bcbbf0, 0x2bce565),
                        (0xd096dc, 0x24096e0, 0x2409a11),
                        (0xd2c4ec, 0x25e8bf0, 0x25e8e7a)]:
    back, delta, size = unpack_from("<IiI", elf, fde+4)
    assert fde+4-back == cie and fde+8+delta == start and start+size == end
    body = elf[start-4096:end-4096]
    rows = list(md.disasm(body, start))
    assert rows[-1].address + rows[-1].size == end
    ins.update((i.address, i) for i in rows)
    print("FDE", hex(fde), hex(start), hex(end), sha256(body).hexdigest())


def show(va):
    i = ins[va]
    print(f"{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    return i


def rip(va):
    i = show(va)
    return va + i.size + i.disp


def imm(va):
    return show(va).operands[-1].imm


def string(va, n):
    if isinstance(n, bool) or n <= 0:
        raise ValueError("string length must be positive: %r" % (n,))
    pos = rip(va)
    return elf[pos:pos+n].decode("ascii")


show(0x2755d03)
assert imm(0x2755d56) == 0x2bcbbf0
for va in (0x2bcbbf5, 0x2bcbc03, 0x2bcbc11, 0x2bcbc15, 0x2bcbc18):
    show(va)
table = rip(0x2bcbc0a)
slot = table + (0xbd - imm(0x2bcbbf8))*4
arm = table + unpack_from("<i", elf, slot)[0]
print("slot", hex(slot), "arm", hex(arm))
assert arm == 0x2bce074 and imm(arm) == 8 and imm(0x2bce0d9) == 0x24096e0
key = string(0x2bce0a2, imm(0x2bce0ae))
variant = string(0x2bce0b7, imm(0x2bce0c3))
for va in (0x24096eb, 0x24096f5, 0x24096fe, 0x2409702, 0x2409706):
    show(va)
for branch, target in [(0x2409739, 0x2409755), (0x2409772, 0x24097c5),
                       (0x24097e4, 0x240982a), (0x2409849, 0x240989c),
                       (0x24098b7, 0x24098d3)]:
    assert ins[branch].mnemonic == "jne" and imm(branch) == target
calls = [show(v) for v in sorted(ins) if 0x24096e0 <= v < 0x24098e9 and ins[v].mnemonic == "call"]
assert len(calls) == 7 and all(i.operands[0].imm == 0x25e8bf0 for i in calls)
for v in (0x25e8bfe, 0x25e8c05, 0x25e8c28, 0x25e8c44, 0x25e8c62, 0x25e8c7e, 0x25e8cbc):
    show(v)


def overlap(low, high):
    # Stores overlap at byte seven, with the low store issued last.
    return (pack("<Q", imm(low)) + pack("<Q", imm(high))[1:]).decode("ascii")


keys = [overlap(0x24097af, 0x24097a0),
        string(0x2409812, 16) + chr(imm(0x240981d)),
        overlap(0x2409886, 0x2409877), string(0x24098b9, imm(0x24098c0))]
offsets = [(8+show(v).disp, 8+show(v+4).disp)
           for v in (0x24097c5, 0x240982a, 0x240989c, 0x24098d3)]
print(key, variant, list(zip(keys, offsets)))
assert offsets[-1][1] + 8 == 104
print(check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
run(["cargo", "+1.95.0", "build", "--locked", "--offline", "-j2", "--manifest-path",
     crate/"Cargo.toml", "--target-dir", work/"target"], check=True)
lib = work/"target/debug/libnode115_signed_action_four_field.rlib"
probe = work/"probe"
run(["rustc", "+1.95.0", "--edition=2021", packet/"probe.rs", "--extern",
     f"node115_signed_action_four_field={lib}", "-o", probe], check=True)
zero = "0x" + "00"*20
for sizes in [(1, 2, 3, 4), (0, 31, 32, 255), (256, 65535, 65536, 0)]:
    values = [c*n for c, n in zip("abcd", sizes)]
    data = "".join(reversed(values)).encode()
    record = bytearray([255]*104)
    record[:8] = pack("<Q", 0xbd)
    pos = len(data)
    for (ptr, length), n in zip(offsets, sizes):
        pos -= n
        record[ptr:ptr+8] = pack("<Q", 4096+pos)
        record[length:length+8] = pack("<Q", n)
    expected = bytearray()
    for named in (True, False):
        action = dict(zip([key]+keys, [variant]+values)) if named else [variant]+values
        outer = dict(user=zero, action=action, id=dict(height=0, tx_index=0),
                     is_frontend=False, expires_after=None, broadcaster={"Broadcaster": zero})
        if not named:
            outer["id"] = [0, 0]
            outer = list(outer.values())
        expected += b"!" + msgpack.packb(action) + msgpack.packb(outer)
    actual = check_output([probe], input=record+data)
    assert actual == expected
    print("equal direct+nested map+array", sizes, len(actual), sha256(actual).hexdigest())
    if sizes[0] == 1:
        print(actual.hex())
        for ptr, length in offsets:
            bad = record.copy()
            bad[ptr:ptr+8] = pack("<Q", 4096+len(data))
            assert check_output([probe], input=bad+data) == b""
            print("rejected out-of-snapshot pointer at", ptr)
