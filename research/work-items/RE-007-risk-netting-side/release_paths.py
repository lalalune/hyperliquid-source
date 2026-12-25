"""RE-007 #3916. Follow side's arithmetic failures to the same unit's Error destructor."""
from pathlib import Path
import struct
import subprocess
import tempfile

import drop
from dispatch import A, FLAGS, build, decode, elf, events, link, need, uw


# Extra compiler flags, side and Error extents, post-transition subtraction
# and two addition JO offsets, CALL offset. First subtraction is always +ba.
CASES = [
    ([], 781, 842, (0x13b, 0x146, 0x172), 653),
    (FLAGS[:1], 781, 864, (0x138, 0x143, 0x15c), 469),
    (FLAGS[1:], 780, 821, (0x137, 0x142, 0x16b), 642),
    (FLAGS, 790, 850, (0x137, 0x142, 0x15b), 468),
    (["-Cllvm-args=-static-likely-prob=70", FLAGS[1]], 790, 828, (0x137, 0x142, 0x15b), 468),
    (["-Cllvm-args=-static-likely-prob=75", FLAGS[1]], 783, 828, (0x137, 0x142, 0x16b), 461),
]


def paths(code, edges, call):
    ins = decode(code)
    for pc, slot, tag in zip((0xba, *edges), (48, 48, 160, 336), (196, 196, 195, 195), strict=True):
        j = ins[pc]
        need(j.mnemonic == "jo", "overflow")
        store = ins[j.operands[0].imm]
        arg = ins[store.address+store.size]
        dest = f"[rsp + {slot:#x}]"
        need((store.mnemonic, store.op_str) == ("mov", f"word ptr {dest}, {tag:#x}"), "store")
        need((arg.mnemonic, arg.op_str) == ("lea", "rdi, "+dest), "argument")
        step = ins[arg.address+arg.size]
        if step.mnemonic == "jmp":
            step = ins[step.operands[0].imm]
        need(step.address == call and step.bytes[0] == 0xe8, "local call")
        back = ins[call+5]
        need(back.mnemonic == "jmp", "return")
        result = ins[back.operands[0].imm]
        need((result.mnemonic, result.op_str) == ("mov", "al, 2"), "None")
        print("JO/store/slot/tag/call/None", pc, store.address, slot, tag, call, result.address)


def local(lib, caller, fields, call):
    candidates = []
    for member in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
        if member.startswith("side.side."):
            data = subprocess.check_output(["ar", "p", lib, member])
            funcs = elf.functions(data)
            if "side" in funcs:
                candidates.append((data, funcs))
    (data, funcs), = candidates
    need(funcs["side"] == (caller, fields), "unit")
    r, = [r for r in fields if r["offset"] == call+1]
    need((r["kind"], r["width"], r["addend"]) == (4, 4, -4) and
         caller[call+1:call+5] == bytes(4), "PLT32")
    name = r["symbol"].removeprefix(".text.")
    need(r["symbol"] == ".text."+name and "drop_in_place$LT$side..errors..Error$GT$" in name,
         "section-local Error")
    body, refs = funcs[name]
    obj = uw.Object(data)
    (_, sec, off, size), = [row for row in obj.functions() if name in row[0]]
    frame = obj.frame(sec, off)
    need(frame["range"] == size == len(body), "Error FDE")
    print("Error", name, size, elf.sha(body), "CFA", frame["cfa"].hex(), body.hex())
    print("fields", [(r["offset"], r["kind"], r["addend"]) for r in refs])
    return data, funcs, name


def partitions(labels, native):
    # Cells selecting one label must still select one label and vice versa.
    need(len(labels) == len(native) == 225, "cell count")
    pairs = set(zip(labels, native))
    need(len(set(labels)) == len(pairs) == len(set(native)) == 15, "case partition")
    return sorted(pairs)


def dispatch(body, labels):
    # Unsigned 16-bit tag, signed >239 guard, subtract 61 and bound the
    # resulting unsigned index at 155. No payload reads before the jump.
    need(body[:14].hex() == "41574156530fb7073def0000007f" and
         body[15:25].hex() == "83c0c33d9b0000000f87" and body[29:32].hex() == "488d0d" and
         body[36:45].hex() == "486304814801c8ffe0", "primary dispatch")
    ins = decode(body)
    need(set(labels) <= ins.keys() and ins[13].operands[0].imm in ins, "boundaries")
    neighbor, one, two = labels[194-61:197-61]
    need(neighbor != one == two == ins[23].operands[0].imm, "194/195/196")
    need(body[one:one+6].hex() == "5b415e415fc3", "pop and return")
    print("tags 194/195/196", neighbor, one, two)


def measure(t, node, args, native, root, case):
    flags, length, size, edges, call = case
    print("extra flags", flags)
    caller, fields, frame = build(root, args, flags)
    need(len(caller) == length and len(fields) == 26, "side")
    if length == t.fde_extent(A):
        need(frame["cfa"] != node.frame(A)["cfa"] and len(decode(caller)) == 182,
             "same extent, different frame and instruction count")
    print("side", length, elf.sha(caller), "CFA", frame["cfa"].hex(), caller.hex())
    paths(caller, edges, call)
    data, funcs, name = local(root/"libside.a", caller, fields, call)
    body, refs = funcs[name]
    need(len(body) == size, "helper extent")
    obj = drop.copies["last"].Object(data)
    labels = []
    for r, (first, count) in zip([r for r in refs if r["kind"] == 2], drop.TABLES.values(), strict=True):
        p = r["offset"]
        need(r["symbol"] == ".rodata."+name and (r["addend"], r["width"]) == (first-4, 4)
             and body[p:p+4] == bytes(4), "PC32")
        labels.extend(drop.copies["table"](obj, ".text."+name, r["symbol"], first, first+4*count))
    print("object labels", labels)
    print("label pairs", partitions(labels, native))
    dispatch(body, labels)
    # A partition alone cannot detect renaming an otherwise unused
    # singleton. Redirect each cell to a different *existing* class.
    for i in range(len(labels)):
        bad = labels.copy()
        bad[i] = labels[134] if labels[i] != labels[134] else labels[133]
        try:
            partitions(bad, native)
        except ValueError:
            continue
        raise ValueError(("accepted cell", i))
    print("225 cross-class redirects rejected")
    if not flags:
        # Keep the negative result. Tag 192 is the only cell for this
        # destination. A bijection is weaker than checking the exact offset.
        bad = labels.copy()
        bad[131] ^= 1
        partitions(bad, native)
        need(labels == native and bad != native, "singleton control")
        print("partition accepts singleton", labels[131], "->", bad[131],
              "but exact offset comparison rejects")
    if not flags:
        rows = {drop.OUT: (name, body, refs)}
        for a, marker in [(drop.IO, "std..io..error..Error"), (drop.INNER, "errors..tm..T")]:
            child, = {r["symbol"].removeprefix(".text.") for r in refs if marker in r["symbol"]}
            rows[a] = (child, *funcs[child])
        drop.compare(t, node, data, rows)
    return caller, body


def main():
    t, node = elf.Target(), uw.load_target()
    print("RE-007 #3916 #115", elf.TARGET_SHA256, hex(A), hex(drop.OUT))
    print(*link.LIB)
    print(*link.SIDE)
    side, helper = [t.read(a, t.fde_extent(a)) for a in (A, drop.OUT)]
    need((len(side), len(helper)) == (783, 842), "target FDEs")
    print("target", side.hex(), helper.hex())
    paths(side, (0x137, 0x142, 0x15b), 649)
    need(A+654+struct.unpack_from("<i", side, 650)[0] == drop.OUT, "callee")
    native = []
    for p, (first, count) in drop.TABLES.items():
        base = drop.BASE+first
        need(drop.OUT+p+4+struct.unpack_from("<i", helper, p)[0] == base, "table reference")
        cells = struct.unpack(f"<{count}i", elf.rodata(t, base, count*4))
        native.extend(base+x-drop.OUT for x in cells)
    print("node labels", native)
    dispatch(helper, native)
    args = events.deps()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        cases = [measure(t, node, args, native, Path(tmp)/str(i), c) for i, c in enumerate(CASES)]
    need(cases[3][0] == cases[4][0] and cases[4][1] == cases[5][1], "isolated effects")
    need(cases[0][0] != cases[1][0] and cases[5][0] != side, "equal lengths")
    equal = sum(a == b for a, b in zip(cases[5][0], side, strict=True))
    need(equal == 414, "last raw comparison")
    print("last build raw", equal, "/ 783")


if __name__ == "__main__":
    main()
