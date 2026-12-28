"""Compose the compact #115 collector from the authenticated slot table."""
import hashlib
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-009-node115-delayed-shared-actions"
A = runpy.run_path(str(BASE / "replay.py"))
X, P, SHA, R = (A[k] for k in ("X", "P", "SHA", "R"))
from abci_hash_slots_115 import GROUP, bind

EVM = runpy.run_path(str(HERE.parent / "RE-009-i11359-compact-hyper-evm" / "verify.py"))
DELAY = HERE.parent / "RE-009-node115-delayed-all-actions" / "oracle.json"
START = X.HEAP_BASE + 0x20000
POINTERS = START + 0x4400
ROOT_NODE = P.V.SCRATCH
SCHEDULER = 0x3DDBDA0
REAL = {
    0x14193F0, 0x14196D0, 0x1419900, 0x14199B0, 0x1419D40, 0x141A020, 0x141A8C0, 0x141AD30,
    0x141B3B0, 0x141B3C0, 0x141B600, 0x141B610, 0x14BBF10, 0x14CEAA0, 0x14CEAC0, 0x15D14F0,
    0x15D1540, 0x1603EB0, 0x1603EC0, 0x35C2C10, 0x35C4280, 0x35C42D0, 0x35C4390, 0x35C4470,
    0x35C44C0, 0x364C8F0, 0x364C940, 0x364CEF0, 0x364CF50, 0x364D040, 0x36581E0, 0x3714510,
    0x3714560, 0x3714C90, 0x3716280, 0x37162E0, 0x3716370, 0x37163E0, 0x37B95C0, 0x37BA2C0,
    0x37BB420, 0x3B83130, 0x3B83140, 0x3B83200, 0x3B83280, 0x3B83430, 0x3B83490, 0x3B83660,
    0x3B836C0, 0x3B842A0, 0x3B84370, 0x3B84900, 0x3BCA2D0, 0x3BCD150, 0x3C4D910, 0x3C4E0F0,
    0x3C4FF00, 0x3C502C0, 0x3C50680, 0x3C51D00, 0x3C52C00, 0x3C52FC0, 0x3C53EC0, 0x3C54A00,
    0x3C54DC0, 0x3C56090, 0x3C56F90, 0x3C57350, 0x3C57710, 0x3C57AD0, 0x3C57E90, 0x3C58260,
    0x3C58620, 0x3C589E0, 0x3C58DA0, 0x3C59160, 0x3C598F0, 0x3C5A7F0, 0x3C5ABB0, 0x3C5AF70,
    0x3C5BAB0, 0x3C5BE70, 0x3C5C9B0, 0x3C5CD70, 0x3C5D130, 0x3C5D8B0, 0x3C5E030, 0x3C5E3F0,
    0x3C5E7B0, 0x3C5EF30, 0x3C601F0, 0x3C60D30, 0x3C614B0, 0x3C61C30, 0x3C62EF0, 0x3C64930,
    0x3C650B0, 0x3C65470, 0x3C67270, 0x3C67DC0, 0x3C68540, 0x3C68CC0, 0x3C6A340, 0x3C6BD80,
    0x3C6C140, 0x3C6C500, 0x3C6C8C0, 0x3D1CAC0, 0x3D1CEE0, 0x3D1DD70, 0x3D1EB60, 0x3D1EBC0,
    0x3D29E20, 0x3D29E70, 0x3D29EE0, 0x3D2B090, 0x3D37A00, 0x3D37A50, 0x3D39030, 0x3D3EAA0,
    0x3D3EB80, 0x3D5E820, 0x3D5E950, 0x3D66DE0, 0x3D66E30, 0x3D66E80, 0x3D67010, 0x3D671B0,
    0x3D674F0, 0x3D68390, 0x3D6AA70, 0x3EF38D0, 0x3EF3930, 0x3EF3990, 0x3EF3AB0, 0x3EF3B40,
    0x41AD060, 0x41AD070, 0x41AD3C0, 0x41AD9A0, 0x41ADC70, 0x41ADE90, 0x41AE280, 0x41AE3E0,
    0x41AE850, 0x41C70D0, 0x41D58F0, 0x41D6130, 0x41D61E0, 0x41D6270, 0x41D62D0, 0x41D67B0,
    0x41D6980, 0x41F7BE0, 0x41F7C30, 0x41F8050, 0x43025F0, 0x4302E60, 0x4302E70, 0x4303710,
    0x4303720, 0x4303B70, 0x4305CF0, 0x4306170, 0x4306A30, 0x4306E30, 0x4307D50, 0x4307DA0,
    0x43084F0, 0x4308550, 0x43085B0, 0x43086B0, 0x430A290, 0x430A2B0, 0x430B920, 0x43C6A00,
    0x43C6A50, 0x43D1400, 0x43D2990, 0x4428440, 0x4428490, 0x443D0D0, 0x443D130, 0x443D1C0,
    0x44E84B0, 0x44E99E0, 0x44E99F0, 0x44EBE70, 0x45070A0, 0x450E0E0, 0x450E130, 0x450E330,
    0x450E540, 0x450ED50, 0x450F180, 0x4510730, 0x4510EA0, 0x4511280, 0x4511A40, 0x4511E20,
    0x4512200, 0x45127D0, 0x4512B40, 0x4513370, 0x4513470, 0x4513970, 0x4513DF0, 0x45146F0,
    0x45147F0, 0x4514870, 0x4514CF0, 0x4514D70, 0x457D600, 0x457D610, 0x457D620, 0x457D630,
    0x459C7F0, 0x459CA80, 0x46A0FB0, 0x46A1300, 0x46A1AC0, 0x46A1D60, 0x46A1FF0, 0x46A2280,
    0x46A2510, 0x46A27A0, 0x46A2A30, 0x46A2CC0, 0x46A31E0, 0x46A3480, 0x46A3710, 0x46A39A0,
    0x46A3EC0, 0x46A4150, 0x46A4670, 0x46A5350, 0x46A5B10, 0x46A6040, 0x46F4510, 0x46F4560,
    0x46F53F0, 0x46F5490, 0x47126A0, 0x4D3E4F0, 0x4D3E770, 0x4D3EAC0, 0x4D9DB00, 0x4D9EEA0,
    0x4DA0520, 0x4DA17E0, 0x4DA1BA0, 0x4DA2320, 0x4DA26E0, 0x4E1A6F0, 0x4E1A740, 0x4E1AB10,
    0x4E1BEA0, 0x57BA3E0, 0x57C0DD0, 0x57C0E30, 0x57C0EC0, 0x5868CD0, 0x5868D30, 0x586A160,
    0x5AB9E10, 0x5AB9E60, 0x5ABA900, 0x5AD08F0, 0x5AD0940, 0x5AD09F0,
}


def word(n):
    return struct.pack("<Q", n)


def empty(sealed):
    b = bytearray(0x42C8)
    b[0x28:0x30] = word(41)
    if sealed:
        for off in (0x1B40+0x300, 0x1EC8, 0x2278):
            struct.pack_into("<I", b, 0x1108+off, 2)
    return b


def hyper(image, raw):
    start = 0x1108
    status, tree, steps = EVM["execute_hyper_evm"](image, raw[start:start+0x26D8])
    assert status == 4 and steps > 0

    def unpack(node):
        if isinstance(node, bytes):
            return bytearray(node)
        out = [None] * (node[-1][0]+1 if node else 0)
        for i, value in node:
            assert out[i] is None
            out[i] = unpack(value)
        return out

    result = unpack(tree)
    assert bytes.fromhex(R.digest_lines(result)[0]) == EVM["encode_reduction_tree"](tree)
    return result


def collector(image, raw, rows, extras):
    col = P.PCollector(image)
    rel = image.relative()
    m = col.m
    m.step_limit = 2_000_000
    methods = REAL | {int(k, 16) for k in extras["bodies"]}
    group = []

    def copy(cpu):
        # A zero-length import copies nothing. The empty string images
        # contain a zero pointer, which must not be dereferenced.
        n = cpu.regs[X.RDX]
        if n:
            cpu.memory.copy(cpu.regs[X.RDI], cpu.regs[X.RSI], n)
        cpu.regs[X.RAX] = cpu.regs[X.RDI]

    def schedule(cpu):
        # Record the 16 singleton (offset, descriptor) rows in order.
        # The caller replays the visitor for each destination separately.
        read, source = cpu.memory.read, cpu.regs[X.RSI]
        assert cpu.regs[X.RDX] == 16
        for i, field in enumerate(GROUP):
            ptr = read(source+i*16, 8)
            assert read(source+i*16+8, 8) == 1
            assert read(ptr, 8) == START+field
            group.append((field, read(ptr+8, 8)))
        cpu.regs[X.RAX] = P.V.OK

    m.slots[P.V.MEMCPY] = copy
    m.calls[SCHEDULER] = schedule
    assert SCHEDULER not in methods
    pointers = b"".join(word(START+off) for off in GROUP)

    def evaluate(index, ptr, descriptor, data=()):
        visit, create = rel[descriptor+24], rel[descriptor+32]
        col._fresh([(START, raw), (POINTERS, pointers)]+list(data))
        m.seen.clear()
        assert col._real(create, {X.RDI: ROOT_NODE}, methods) == ROOT_NODE & 255
        assert col._real(visit, {X.RDI: ptr, X.RSI: ROOT_NODE}, methods) == P.V.OK
        tree, retained = col.read_tree(ROOT_NODE)
        assert not col.leaks(retained) and tree is not None
        observed[index] = sorted(set(m.seen) & image.fde_ends.keys())
        assert visit in observed[index] and create in observed[index]
        return tree

    observed = {}
    top = evaluate("0", POINTERS, int(rows[0]["vtable"], 16))
    assert top == [None]*16 and len(group) == 16
    locus = [evaluate("0."+str(i), START+off, d) for i, (off, d) in enumerate(group)]
    trees = [locus]
    for i, row in enumerate(rows[1:], 1):
        assert row["slot"] == i
        offset = int(row["box_field"], 16)
        if i == 31:
            assert offset == 0x1108 and int(row["method_0"], 16) == 0x566FF20
            tree = hyper(image, raw)
        else:
            tree = evaluate(str(i), START+offset, int(row["vtable"], 16))
        trees.append(tree)

    queues = []
    for order, mask in enumerate((0, 7)):
        meta, buffers = extras["fields"][mask]
        queue = bytes.fromhex(extras["queues"][order])
        raw[0x40C0:0x4138] = bytes.fromhex(meta)
        allocations = [(extras["queue_base"], queue)]
        for _, parts in extras["samples"] + [[meta, buffers]]:
            allocations.extend((p, bytes.fromhex(v)) for p, v in parts)
        tree = evaluate("41."+str(order), START+0x40C0, int(rows[41]["vtable"], 16), allocations)
        assert list(R.digest_lines(tree)) == extras["roots"][order]
        queues.append(tree)
    return trees, group, observed, queues


def build():
    assert __debug__
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    table = bind(image.blob)
    assert table["sha256"] == SHA and len(table["slots"]) == 59
    rows = table["slots"]
    extras = json.loads(DELAY.read_text(encoding="utf-8"))
    assert extras["sha256"] == SHA
    original_size, end = X.HEAP_SIZE, P.E.NODES
    try:
        X.HEAP_SIZE = 16 << 20
        P.E.NODES = X.HEAP_BASE+X.HEAP_SIZE
        trees, group, seen, queues = collector(image, empty(True), rows, extras)
        roots = {"sealed": R.digest_lines(trees)[1]}
        slots = [R.digest_lines(t) for t in trees]
        children = [R.digest_lines(t) for t in trees[0]]
        original_queue = trees[41]
        for name, branch in zip(("forward", "reverse"), queues):
            trees[41] = branch
            roots[name] = R.digest_lines(trees)[1]
        trees[41] = original_queue
        # Only the three HyperEVM cache/tag words change.
        cold = hyper(image, empty(False))
        trees[31] = cold
        roots["cold"] = R.digest_lines(trees)[1]
        assert len(set(roots.values())) == 4
        bodies = {}
        for start in sorted({a for heads in seen.values() for a in heads}):
            _, stop = image.exact_fde(start)
            file = image.offset(start)
            bodies[hex(start)] = [hex(stop), hashlib.sha256(image.blob[file:file+stop-start]).hexdigest()]
        return dict(sha256=SHA, group=[[hex(a), hex(b)] for a, b in group],
                    calls={key: [hex(a) for a in val] for key, val in seen.items()},
                    bodies=bodies, slots=slots, locus=children, cold=R.digest_lines(cold), roots=roots)
    finally:
        X.HEAP_SIZE = original_size
        P.E.NODES = end


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    doc = build()
    assert (HERE / "oracle.json").read_text(encoding="utf-8") == json.dumps(doc, indent=1, sort_keys=True) + "\n"
    print("SHA-256", SHA)
    print(len(doc["bodies"]), "FDEs, 16 Locus children, 59 Exchange slots,", len(doc["roots"]), "roots")
