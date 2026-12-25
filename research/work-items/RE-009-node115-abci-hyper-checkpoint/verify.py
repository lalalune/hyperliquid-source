"""Offline #115 Exchange.hyper_evm reader, block admission and three named writers."""

import hashlib
import importlib.util
import struct
import sys
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
KEY = ("exchange", 31)


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / name / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


v = load("RE-009-node115-abci-typed-checkpoint")
h = load("RE-009-i11359-compact-hyper-evm")
X, require, H, s, a, d, u, NIL = v.X, v.require, v.H, v.s, v.a, v.d, v.u, v.NIL
rb, rn, rl = h.rlp_bytes, h.rlp_uint, h.rlp_list
EMPTY = h.keccak256(H("80"))
OMMERS = h.keccak256(H("c0"))
NAMES = (
    "state2 latest_block2 small_block_context big_block_context is_initialized "
    "l1_to_evm_native_token_queue l1_to_evm_erc20_queue l1_transfers_enabled "
    "disabled_core_writer_actions put ul ub ft mrb dt"
).split()

# Source operands in narrow and runtime writer order. Offsets are relative
# to the HyperEvm argument. The field from state2 here is block_hashes.
LAYOUT = [
    (0x434B09D, 0xB38, 0x518D3C6, 0x1B20, 0x20),
    (0x434B1C2, 0x000, 0x56740F2, 0x1B40, 0x378),
    (0x434B1D8, 0x388, 0x5674111, 0x1EC8, 0x3B0),
    (0x434B203, 0x738, 0x567413C, 0x2278, 0x3B0),
    (0x434B22E, 0xBB0, 0x5674167, 0x26D0, 1),
    (0x434B277, 0xAE8, 0x56741B0, 0x2628, 0x18),
    (0x434B296, 0xB00, 0x56741CF, 0x2640, 0x18),
    (0x434B2B5, 0xBB1, 0x56741EE, 0x26D1, 1),
    (0x434B2E1, 0xB78, 0x567421A, 0x2698, 0x18),
    (0x434B300, 0xB58, 0x5674239, 0x2678, 0x20),
    (0x434B31F, 0xBB2, 0x5674264, 0x26D2, 1),
    (0x434B34B, 0xB90, 0x5674290, 0x26B0, 0x20),
    (0x434B372, 0xB18, 0x56742AF, 0x2658, 0x20),
    (0x434B38D, 0x378, 0x56742CE, 0x1EB8, 0x10),
    (0x434B3AF, 0xBB3, 0x56742FC, 0x26D3, 1),
]


def bind(image):
    def raw(va, n):
        start = image.offset(va)
        return image.blob[start : start + n]

    require(X.SHA256 == h.TARGET_SHA == SHA, "target digest")
    v.check_fields(image)
    for pc in (
        0x2FD7260, 0x33B8530, 0x3197450, 0x315DE10, 0x4212C50, 0x41D5D90, 0x176CC20,
        0x176D6C0, 0x1426DC0, 0x43140F0, 0x432B940, 0x1439BC0, 0x633A380, 0x633A460,
        0x3C13960, 0x3D33000, 0x434AF20, 0x5673FF0, 0x518D280, 0x5AF7A60, 0x5678810,
    ):
        image.exact_fde(pc)
    require(0x655820 + struct.unpack("<i", raw(0x655820 + 31 * 4, 4))[0] == 0x2FD88B9, "map arm")
    require(raw(0x2FD88C7, 8) == H("488dbc24380b0000"), "reader result")
    require(raw(0x33BC068, 5) == H("bab80b0000"), "reader copy size")
    require(raw(0x2FD893C, 8) == H("4c89b424d8560000"), "Exchange scratch move")
    require(raw(0x457C40, 32) == EMPTY and raw(0x457D80, 32) == OMMERS, "empty constants")
    keys = "".join(NAMES).encode()
    require(raw(0x9292B6, len(keys)) == keys, "field literals")
    for va in (0x7BA55D, 0x9297E7):
        require(raw(va, 9) == b"hyper_evm", "Exchange field name")
    for call, target in (
        (0x2FD88D4, 0x33B8530), (0x3C15054, 0x3D33000), (0x3D3303C, 0x434AF20),
        (0x5481281, 0x5673FF0), (0x5482231, 0x5673FF0), (0x41D5E2F, 0x432B940),
        (0x41D5E47, 0x43140F0), (0x41D5E71, 0x1439BC0),
    ):
        ins = X.decode(raw, call)
        require(ins.target == target and ins.op == ("jmp" if call == 0x3D3303C else "call"), hex(call))
    for slot, target in ((0x64E25A8, 0x41D5D90), (0x64E22D8, 0x176CC20), (0x64DF880, 0x1426DC0)):
        require(image.relative()[slot] == target, "conversion slot")
    rows = ["field\tnarrow_pc\tnarrow_bytes\tnarrow_offset\truntime_pc\truntime_bytes\truntime_offset\twidth"]
    for name, (pc, src, pc2, dst, width) in zip(NAMES, LAYOUT, strict=True):
        cells = [name]
        for address, offset in ((pc, src), (pc2, dst)):
            ins = X.decode(raw, address)
            if offset == 0:
                require(ins.b == ("r", X.R15), name)
            else:
                require(ins.b == ("m", X.R15, None, 1, offset, False), name)
            cells.extend([hex(address), raw(address, ins.size).hex(), hex(offset)])
        rows.append("\t".join([*cells, hex(width)]))
    return ("\n".join(rows) + "\n").encode()


def binary(data):
    n = len(data)
    return (bytes([0xC4, n]) if n < 256 else H("c5") + n.to_bytes(2, "big")) + data


def fill(n, count=32):
    return binary(bytes([n]) * count)


def q(n, width=8):
    return binary(n.to_bytes(width, "big"))


def array(items):
    if len(items) < 16:
        return a(items)
    return H("dc") + len(items).to_bytes(2, "big") + b"".join(items)


# Build synthetic positional records. The independent RLP here supplies
# valid block seals and ordered roots. #115 itself decides their admission.
def transaction(i, plain=False):
    name = ("Legacy", "Eip2930", "Eip1559", "Eip4844", "Eip7702")[i]
    parity = 0 if plain else 1
    sig = a([q(12, 32), q(14, 32), q(parity)])
    tx = [NIL if plain else q(1), q(20)]
    rlp = ([] if i == 0 else [rn(1)]) + [rn(20)]
    if i < 2:
        tx += [q(50, 16), q(1234)]
        rlp.append(rn(50))
    else:
        tx += [q(1234), q(50, 16), q(32, 16)]
        rlp.extend([rn(32), rn(50)])
    tx.extend([NIL if plain else u(3), q(5, 32)])
    rlp.extend([rn(1234), rb(b"" if plain else bytes([3]) * 20), rn(5), rb(H("3415"))])
    if i:
        tx.append(a([a([u(1), a([fill(2)])])]))
        rlp.append(rl([rl([rb(bytes([1]) * 20), rl([rb(bytes([2]) * 32)])])]))
    if i == 3:
        tx.extend([a([fill(12)]), q(15, 16)])
        rlp.extend([rn(15), rl([rb(bytes([12]) * 32)])])
    if i == 4:
        tx.append(a([a([q(2, 32), u(4), q(5), H("01"), q(11, 32), q(1, 32)])]))
        rlp.append(rl([rl([rn(2), rb(bytes([4]) * 20), rn(5), rn(1), rn(11), rn(1)])]))
    tx.append(binary(H("3415")))
    rlp.extend([rn(parity if i else (27 if plain else 38)), rn(12), rn(14)])
    return a([sig, d([(s(name), a(tx))])]), (bytes([i]) if i else b"") + rl(rlp)


def withdrawal(i):
    return (
        a([q(i), q(2), u(3), q(4)]),
        rl([rn(i), rn(2), rb(bytes([3]) * 20), rn(4)]),
    )


def ordered_root(rows):
    # Closed forms for 0, 1 and 2..15 items. Key 0 is 0x80, others
    # are single positive fixints. Inputs never contain a longer key.
    require(len(rows) < 16, "fixture trie")
    if not rows:
        return EMPTY
    if len(rows) == 1:
        return h.keccak256(rl([rb(H("2080")), rb(rows[0][1])]))

    def ref(node):
        return node if len(node) < 32 else rb(h.keccak256(node))

    def branch(children):
        return rl([children.get(i, H("80")) for i in range(17)])

    if len(rows) == 2:
        right = rl([H("31"), rb(rows[1][1])])
    else:
        right = branch({i: ref(rl([H("20"), rb(value)])) for i, (_, value) in enumerate(rows) if i})
    left = rl([H("30"), rb(rows[0][1])])
    return h.keccak256(branch({0: ref(right), 8: ref(left)}))


def block(number=10, txs=(), withdrawals=None, full=False, changes=None, stale=False):
    fields = [
        fill(1), binary(OMMERS), u(3), binary(bytes(32) if number else EMPTY),
        binary(ordered_root(txs)), fill(6), fill(7, 256), q(9, 32), q(number),
        q(11), q(12), q(13), binary(b""), fill(15), fill(16, 8),
    ]
    if full:
        fields.extend([
            q(17), binary(ordered_root(withdrawals) if number else EMPTY),
            q(19), q(20), fill(21), fill(22), fill(23), q(24),
        ])
    for idx, value in (changes or {}).items():
        fields[idx] = value
    encoded = []
    for i, field in enumerate(fields):
        if field == NIL:
            continue
        raw = field[3:] if field[0] == 0xC5 else field[2:]
        encoded.append(rn(int.from_bytes(raw, "big")) if i in (7, 8, 9, 10, 11, 15, 17, 18, 22) else rb(raw))
    seal = bytearray(h.keccak256(rl(encoded)))
    if stale:
        seal[-1] ^= 1
    header = a([binary(seal), array(fields)])
    body = a([a([x[0] for x in txs]), a([]), NIL if withdrawals is None else a([x[0] for x in withdrawals])])
    return d([(s("Reth115"), a([header, body]))])


def context(guard, pending=(), latest=NIL):
    rows = a([a([v.T, wire]) for wire, _ in pending])
    pool = a([v.pair(u(2), rows) if pending else a([]), bytes([len(pending)])])
    return a([pool, H(guard), latest])


def fixture(latest, rich=False, small=None, big=None):
    hashes = v.pairs([(q(2**64 + 1, 32), fill(12)), (q(1, 32), fill(11))]) if rich else a([])
    state = a([d([(s("NoEvmDb"), d([]))]), hashes])
    if rich:
        native = a([a([fill(4), u(5)]), a([q(6, 32), u(7)])])
        send = a([fill(8), H("ceffffffff"), H("0a"), H("0b"), binary(b"abc")])
        erc = a([a([H("02"), u(4), u(5), fill(6), u(7), send])])
        future = a([a([H("03"), u(7), u(8), fill(9), u(10), NIL])])
        tail = [H("c3"), native, erc, H("c2"), H("93920620920309920308"), v.pair(u(3), H("07")),
                H("c3"), fill(254), future, H("09"), H("c2")]
    else:
        tail = [H("c2"), a([]), a([]), H("c3"), a([]), a([]), H("c2"), fill(0), a([]), NIL, H("c3")]
    return a([state, latest, small or context("9203cd07d0"), big or context("9204cdea60"), *tail])


def cases():
    return {
        "populated": fixture(
            block(txs=[transaction(2)], withdrawals=[withdrawal(1), withdrawal(2)], full=True,
                  changes={12: binary(H("0102"))}),
            rich=True,
            small=context("9203cd07d0", [transaction(0, True)], block(5)),
        ),
        "alternate": fixture(block()),
        "envelopes": fixture(block(txs=[transaction(i) for i in range(5)] + [transaction(0, True)])),
        "genesis": fixture(
            block(0, withdrawals=[withdrawal(1)], full=True, changes={7: fill(128), 12: fill(7, 60)}),
            big=context("9204cdea60", [transaction(4)], block(1, withdrawals=[], full=True)),
        ),
    }


# The named writers use the high-word shuffle while reversing U256 bytes.
# Keep the extension local to this process, using the compact interpreter.
decode = X.decode


BYTE_SHUFFLES = {"pshufhw", "punpcklbw", "punpckhbw", "packuswb"}
SHUFFLE_PREFIXES = tuple(map(H, ("f30f70", "660f68", "660f60", "660f67")))


def decode_extra(read_at, pc):
    prefix = read_at(pc, 5)
    if 0x40 <= prefix[1] <= 0x4F:
        prefix = prefix[:1] + prefix[2:]
    if prefix[3] >= 0xC0 and bytes(prefix[:3]) in SHUFFLE_PREFIXES:
        return h.decode_ext(read_at, pc)
    return decode(read_at, pc)


class WriterCPU(X.Machine):
    def step(self, row):
        if row.op in BYTE_SHUFFLES:
            return h.HashMachine.step_ext(self, row)
        return super().step(row)


def make_reader(image):
    # The same bsr(0) model used for compact Header::hash_slow. Only
    # reader-side instructions in this run need it. No hash call is stubbed.
    v.trackers._psllq(image)
    v.thread_state(image)
    v.emulate.READERS[31] = 0x33B8530
    reader = v.maps.Reader(image)

    class Machine(reader._machine):
        def step(self, row):
            self.steps += 1
            if row.op == "bsr" or row.op in BYTE_SHUFFLES:
                return h.HashMachine.step_ext(self, row)
            return super().step(row)

    reader._machine = Machine
    return reader


def read(reader, raw):
    # The inherited one-entry fixture reserves 0x1000 bytes for key + data.
    require(len(s("hyper_evm")) + len(raw) <= 0x1000, "reader input overlaps accumulator")
    r = v.read(reader, *KEY, raw)
    require(r.arm == 0x2FD88B9 and (0x2FD88D4, 0x33B8530) in r.calls, "wrong Exchange dispatch")
    require(r.m.heap.next < X.HEAP_BASE + 0x170000, "reader allocation extent")
    return r


def accepted(reader, raw):
    r = read(reader, raw)
    require(r.status == "accepted" and not r.left, (r.status, r.left, r.error, r.text))
    targets = {dst for _, dst in r.calls}
    require({0x3197450, 0x315DE10, 0x41D5D90, 0x1426DC0, 0x43140F0, 0x432B940} <= targets,
            "missing state, context or admission call")
    require(0x41D6075 in r.m.cache and 0x41D5F85 not in r.m.cache, "block check result")
    data = r.m.memory.bytes_at(r.frame + 0xB38, 0xBB8)
    require(data == r.m.memory.bytes_at(r.frame + 0x56D8, 0xBB8), "visitor scratch copy")
    return r, data


def narrow(reader, r, data):
    # Feed the unmodified reader value to the third Exchange writer's
    # field wrapper. Keep all data-dependent calls, including its tail jump.
    class Writer(X.Machine):
        def step(self, row):
            if row.op in ("call", "calli", "jmpi"):
                dst = row.target if row.op == "call" else self.get(row.a, 8)
                if row.op != "call" and not dst and row.a[0] == "m":
                    slot = self.address(row.a)
                    name = reader.syms.get(slot)
                    libc = v.emulate.base.LIBC
                    if name in libc:
                        dst = 0x7600002000 + 16 * list(libc).index(name)
                        self.memory.statics[slot] = dst
                        self.slots[dst] = libc[name]
                if dst not in self.calls and dst not in self.slots:
                    self.real.add(dst)
            return super().step(row)

    m = Writer(reader.im)
    m.real = set()
    mem = m.memory
    mem.reset()
    mem.statics.update(reader.im.relative())
    m.heap = v.emulate.Heap()
    m.heap.next = X.HEAP_BASE + 0x170000
    for table in (m.slots, m.calls):
        table.update({v.emulate.ALLOC: m.heap.alloc, v.emulate.REALLOC: m.heap.realloc, v.emulate.FREE: m.heap.free})
    mem.heap[:0x170000] = r.m.memory.heap[:0x170000]
    mem.put_bytes(v.SER, struct.pack("<Q", v.VEC) + H("0004000100"))
    mem.put_bytes(v.VEC, struct.pack("<QQQ", 0x100000, v.OUT, 0))
    mem.put_bytes(v.BASE, data)
    ret = m.run(0x3D33000, {X.RDI: v.SER + 32, X.RSI: v.SER, X.RDX: v.BASE})
    require(ret == v.SER + 32 and mem.read(ret, 8) == 0x8000000000000004, "narrow result")
    require(0x434AF20 in m.seen and 0x434B1C8 in m.seen, "narrow dispatch")
    out = mem.bytes_at(v.OUT, mem.read(v.VEC + 16, 8))
    require(out.startswith(s("hyper_evm")), "narrow name")
    return out[len(s("hyper_evm")):], m.steps


def runtime(reader, r, data, layout, fill_byte):
    material = bytearray([fill_byte]) * 0x26D8
    for _, src, _, dst, width in LAYOUT:
        material[dst : dst + width] = data[src : src + width]
    trace = []
    frame = v.write_frame(reader, {KEY: material}, r.m.memory, layout, trace)
    row = next(e for e in trace if (e["scope"], e["index"]) == KEY)
    name = s("hyper_evm")
    require(frame[row["begin"] - len(name) : row["begin"]] == name, "runtime name")
    require(row["target"] == "0x5673ff0", "runtime helper")
    return frame[row["begin"] : row["end"]]


def cache_records(name, result, data):
    # A block stores a Vec<Tx> at +0x330. The contexts' map rows have an
    # Address key and a Vec<(Time, Tx)> value at +0x18.
    mem = result.m.memory
    rows = []
    if name == "envelopes":
        _, pointer, count = struct.unpack_from("<QQQ", data, 0x330)
        require(count == 6, "body count")
        items = [(pointer + 0x150 * i, i % 5, i == 5) for i in range(count)]
    elif name in ("populated", "genesis"):
        small = name == "populated"
        base = 0x388 if small else 0x738
        cap, pointer, head, count = struct.unpack_from("<QQQQ", data, base + 0x378)
        require((cap, head, count) == (1, 0, 1), "one mempool row")
        require(mem.bytes_at(pointer, 20) == bytes([2]) * 20, "mempool address")
        require(mem.read(pointer + 0x28, 8) == 1, "transaction count")
        items = [(mem.read(pointer + 0x20, 8) + 0x10, 0 if small else 4, small)]
    else:
        return []
    for i, (at, tag, plain) in enumerate(items):
        require(mem.read(at, 8) == tag, "transaction variant")
        offset = (0xE8, 0xF8, 0x108, 0x128, 0x118)[tag]
        require(mem.read(at + offset + 32, 4) == 0, "cache state")
        digest = mem.bytes_at(at + offset, 32)
        require(digest == h.keccak256(transaction(tag, plain)[1]), "cache contents")
        rows.append(f"{name}\t{i}\t{tag}\t{offset:#x}\t{digest.hex()}")
    return rows


def compare(reader, name, raw):
    r, data = accepted(reader, raw)
    emitted, steps = narrow(reader, r, data)
    require(emitted != raw, "expected conversion from positional records")
    r2, data2 = accepted(reader, emitted)
    require(narrow(reader, r2, data2)[0] == emitted, "second narrow write")
    for layout in ("compact", "expanded"):
        require(runtime(reader, r, data, layout, 0) == emitted, "first " + layout)
        require(runtime(reader, r2, data2, layout, 0xA5) == emitted, "second " + layout)
    print(name, "input", len(raw), "named", len(emitted), "sha256", hashlib.sha256(emitted).hexdigest(),
          "reader steps", r.m.steps, r2.m.steps, "narrow steps", steps, "six writes equal")
    records = cache_records(name, r2, data2)
    require(cache_records(name, r, data) == records, "cache projection changed")
    return emitted, records


def controls(reader, values):
    rows = ["case\tbytes\tsha256\tstatus\ttag\tleft\tmessage"]
    # Reseal incorrect roots. Each must pass the initial hash comparison,
    # then fail inside 0x41d5d90 after the ommer and transaction root calls.
    for name, options in (
        ("seal", {"stale": True}),
        ("state", {"changes": {3: fill(3)}}),
        ("ommers", {"changes": {1: fill(3)}}),
        ("transactions", {"changes": {4: fill(3)}}),
        ("withdrawals", {"full": True, "withdrawals": [], "changes": {16: fill(3)}}),
        ("genesis", {"number": 0}),
    ):
        raw = fixture(block(**options))
        r = read(reader, raw)
        require(r.status == "returned" and r.text == "EVM block hash mismatch", name)
        require((0x41D5E2F in r.m.cache) == (name != "seal") and 0x41D5F85 in r.m.cache, name)
        rows.append([name, len(raw), hashlib.sha256(raw).hexdigest(), r.status, r.error[0], r.left, r.text])
    for name, raw in (
        ("wrong_type", H("c3")),
        ("truncated", values["alternate"][:-1]),
        ("bad_db", values["alternate"].replace(s("NoEvmDb"), s("BadDb"))),
        ("bad_block", values["alternate"].replace(s("Reth115"), s("Reth114"))),
    ):
        r = read(reader, raw)
        require(r.status in ("returned", "rejected") and r.error is not None, (name, r.status))
        rows.append([name, len(raw), hashlib.sha256(raw).hexdigest(), r.status, r.error[0], r.left, "-"])
    # An over-wide integer is accepted but canonicalized by the native writer.
    before = s("mrb") + H("09")
    changed = values["populated"].replace(before, s("mrb") + H("cc09"))
    require(changed != values["populated"], "noncanonical mutation")
    r, data = accepted(reader, changed)
    require(narrow(reader, r, data)[0] == values["populated"], "canonicalization")
    rows.append(["overwide_mrb", len(changed), hashlib.sha256(changed).hexdigest(), r.status, "-", r.left,
                 "canonicalized to populated"])
    print("controls", len(rows) - 1, "including six block refusals and canonicalization")
    return (rows[0] + "\n" + "".join("\t".join(map(str, row)) + "\n" for row in rows[1:])).encode()


def main():
    image = X.load_image()
    print("RE-009-node115-abci-hyper-checkpoint #115", X.SHA256)
    results = {"layout.tsv": bind(image)}
    reader = make_reader(image)
    values, caches = {}, {}
    rows = ["fixture\tscope\tindex\tkey\tinput\tencoded\trefused"]
    with (patch.object(X, "STACK_SIZE", 0x80000), patch.object(X, "Machine", WriterCPU),
          patch.object(X, "decode", decode_extra)):
        for name, raw in cases().items():
            value, caches[name] = compare(reader, name, raw)
            values[name] = results[name + "-31.rmp"] = value
            if name in ("populated", "alternate"):
                rows.append("\t".join([name, "exchange", "31", "hyper_evm", raw.hex(), value.hex(), "c3"]))
        results["controls.tsv"] = controls(reader, values)
    results["replay.tsv"] = ("\n".join(rows) + "\n").encode()
    cache = ["fixture\trow\ttag\tcache_offset\tkeccak256"]
    for name in ("envelopes", "populated", "genesis"):
        cache.extend(caches[name])
    results["cache.tsv"] = ("\n".join(cache) + "\n").encode()
    print("verified", len(cache) - 1, "transaction cache entries on both reader passes")
    for name, content in results.items():
        path = HERE / name
        if "--write" in sys.argv:
            path.write_bytes(content)
        require(path.read_bytes() == content, name + " differs")
    print("PASS", len(values), "canonical named values, two reader passes each, three writer paths")


if __name__ == "__main__":
    main()
