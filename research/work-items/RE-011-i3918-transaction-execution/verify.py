"""Prints observations.txt: the block context of every chain, a few single runs, the check of cases.txt and the
controls. `--write` replaces cases.txt. About ten minutes on one core."""
import collections
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cases as K  # noqa: E402
from gen import shortened, text  # noqa: E402
from node import NETS, Node, keccak256  # noqa: E402
from x86_115 import RBX, SHA256, Halt, load_image  # noqa: E402

image = load_image()
print("target", SHA256)

# -- the context that 0x433dc40 builds
seen = collections.Counter()
for chain in NETS:
    for time in (0, 1_700_000_000, 1_775_000_000, 4_000_000_000):
        for number in (1, 100, 1 << 40):
            for big in (False, True):
                n = Node(image, {}, {}, chain=chain, time=time, number=number, big=big)
                c = n.mem.bytes_at(n.ctx, 0x210)
                word = lambda at: struct.unpack_from("<Q", c, at)[0]  # noqa: E731
                assert (word(0x30), word(0x50)) == (number, time)
                seen["chain id %d, big %d: SpecId byte %d, gas limit %d, base fee %d, beneficiary %s, prevrandao %s" % (
                    word(0x138), big, c[0x148], word(0x90), word(0x98), "zero" if not any(c[0xA0:0xB4]) else "set",
                    "zero" if c[0xBC] == 1 and not any(c[0xBD:0xDD]) else "other")] += 1
print("\ncontext, by chain and lane; each line for 4 times and 3 block numbers")
for line, count in sorted(seen.items()):
    print("  %s (%d)" % (line, count))

# -- the prices that the interpreter loop 0x4340ae0 takes before it calls the handler of an opcode
loop = Node(image, {K.A: [0, K.ETHER, b""], K.C: [1, 0, b"\x5b"]}, {})
tables, enter = set(), loop.m.enter
loop.m.enter = lambda to: (tables.add(loop.m.regs[RBX]) if loop.m.last == 0x4340B11 else None, enter(to))[1]
loop.transact(K.tx(K.C))
(table,) = tables
prices = struct.unpack("<256H", loop.mem.bytes_at(table + 0x800, 512))
print("\nprice before the handler, by opcode")
for at in range(0, 256, 16):
    print("  %02x: %s" % (at, " ".join(map(str, prices[at:at + 16]))))

# -- single runs that the replay cannot express
print("\nsingle runs")
code = K.ops(("p", 1), 0x54, K.STORE(2), K.addr(K.D), 0x31, K.STORE(3), K.call(0xF1, K.D, 50_000), K.STORE(4))
rows = {K.A: [0, K.ETHER, b""], K.C: [1, 5, code], K.D: [1, 7, b"\x5f\x5f\xfd"]}
for name, faults in (("no failed read", ()), ("storage read fails", [("storage", K.C, 1)]),
                     ("account read of the callee fails", [("account", K.D)]),
                     ("code read of the callee fails", [("code", keccak256(rows[K.D][2]))]),
                     ("account read of the sender fails", [("account", K.A)])):
    r = Node(image, rows, {(K.C, 1): 9}, faults=faults).transact(K.tx(K.C))
    slots = r["changes"][K.C]["slots"] if r.get("changes") else {}
    print("  %s: %s, slots %s" % (name, r["kind"] if r["kind"] != "refused" else "refused with tag %d" % r["words"][0],
                                  {k: hex(v) for k, v in sorted(slots.items())}))
r = Node(image, rows, {}).transact(K.tx(K.C, kind=4))
print("  transaction of type 4: refused with tag %d" % r["words"][0])


# -- cases.txt
def everything():
    out, kinds = [], collections.Counter()
    byte = [shortened(c, image) if c["name"].count("-") == 1 else c for c in K.opcodes()]
    for c in K.written() + byte + K.drawn(400) + [shortened(c, image) for c in K.drawn(300, 400)] + K.modexp():
        lines, _ = text(c, image)
        out += lines
        kinds.update(x.split()[0] for x in lines if x.split()[0] in ("success", "revert", "halt", "refused"))
        kinds["cases"] += 1
    return "\n".join(out) + "\n", kinds


made, kinds = everything()
path = HERE / "cases.txt"
if "--write" in sys.argv:
    path.write_text(made)
print("\ncases.txt %s: %s" % ("equal" if path.read_text() == made else "DIFFERS",
                              ", ".join("%d %s" % (v, k) for k, v in sorted(kinds.items()))))

# -- controls: one immediate of the target changed, the named case must change
print("\ncontrols")
by_name = {c["name"]: c for c in K.written()}
saved = {block.split(" ", 1)[0]: ("case " + block).rstrip("\n").split("\n") for block in made.split("case ")[1:]}
for va, value, name, what in (
        (0x433E599, 100_000_000, "transfer", "base fee floor"), (0x433DD35, 3_000_000, "refused-over-block-gas", "block gas"),
        (0x5BE27AA, 21_000, "transfer", "price of a transaction"),
        (0x5BE2831, 4_800, "sstore-100", "refund of a cleared slot"), (0x5BE270B, 9_000, "call-f1-3", "value of a call"),
        (0x5BE2748, 2_300, "call-f1-3", "stipend"), (0x5BE2932, 32_000, "create", "price of CREATE")):
    raw = image.blob[image.offset(va):image.offset(va) + 16]
    at = raw.index(struct.pack("<I", value))
    try:
        got = text(by_name[name], image, patches={va + at: raw[at] ^ 1})[0]
        state = "NOT DETECTED" if got == saved[name] else "detected"
    except Halt as e:
        state = "detected (%s)" % str(e)[:60]
    print("  %#x %s, %s: %s" % (va, what, name, state))
