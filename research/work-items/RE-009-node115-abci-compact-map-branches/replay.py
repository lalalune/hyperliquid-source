"""Interpret the #115 compact Exchange map visitors against two physical representations."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

if not __debug__:
    raise SystemExit("assertions required")

HERE = Path(__file__).resolve().parent
WORK = Path("research/work-items").resolve()
SEALED = WORK / "RE-009-node115-complete-compact-roots/oracle.json"


def load(name, path):
    spec = spec_from_file_location(name, WORK / path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


book = load("book", "RE-009-i11359-compact-book-records/verify.py")
ref = load("reference", "RE-009-node115-hash-signature-tracker-root/reference.py")
from abci_hash_slots_115 import bind

q, d = book.q, book.d
NIL = q(1 << 63)
THREE = (3, 7, 19)
SEVEN = (1, 3, 7, 19, 28, 34, 37)

# Site, tree iterator, parent, keys, key size, values, value size, count, edges, ring value offset.
# A tree has eleven key and value cells and up to twelve edges.
HISTORY = (0x3C53EC0, 0x37C6220, 0x210, 0x218, 8, 0, 48, 0x272, 0x278, 8)
VALIDATORS = (0x3C57710, 0x37C5530, 0x160, 0, 32, 0x168, 72, 0x482, 0x488, 32)
MEMBERS = (0x3C53380, 0x37C4430, 0, 0x60, 20, 8, 8, 0x13E, 0x140, 24)
SPOT_A = (0x4DA26E0, 0x51356D0, 0x160, 0x168, 20, 0, 32, 0x246, 0x248, 24)
SPOT_B = (0x4DA17E0, *SPOT_A[1:])
FIRST = (0x4DA2AA0, 0x5137810, 0, 8, 8, 0x60, 104, 0x4DA, 0x4E0, 8)
SECOND = (0x4D9F260, 0x5139A50, 0, 8, 8, 0x60, 88, 0x42A, 0x430, 8)
RANGES = (0x3C6C140, 0x37C9030, 0x160, 0x168, 8, 0, 32, 0x1C2, 0x1C8, 8)
RESERVE = (0x3C69BC0, 0x37C5760, 0, 8, 8, 0x60, 72, 0x37A, 0x380, 8)
MSC_A = (0x3C601F0, 0x37C2EF0, 0xB0, 0xB8, 20, 0, 16, 0x196, 0x198, 24)
MSC_B = (0x3C52C00, 0x37CC0C0, 0, 8, 20, 0xE4, 36, 0x272, 0x278, 20)
# Bits select the representation for each map. Staking runs the validator/owner
# visitors both in the history map and in a separate current record.
LAYOUTS = {
    9: (HISTORY, VALIDATORS, MEMBERS, VALIDATORS, MEMBERS),
    18: (SPOT_A, FIRST, SPOT_B, SECOND),
    22: (RANGES,),
    36: (RESERVE,),
    58: (MSC_A, MSC_B),
}
OFFSETS = {9: 0x3F08, 18: 0x3CE8, 22: 0x3FC8, 36: 0x4038, 58: 0x3908}


def raw(i, width=20):
    return bytes([i]) * width


def clock(i):
    return d((2026 << 13) | ((150+i) << 4) | 3) + d(3610+i) + d(1_000_003*i)


class Fixture(book.Case):
    def __init__(self, slot, mask, large):
        super().__init__(115, [])
        self.slot, self.mask = slot, mask
        self.large = large
        self.order = tuple(range(1, 66)) if large else SEVEN
        self.short = self.order if large else THREE
        self.next = book.HEAP + (1+list(LAYOUTS).index(slot))*0x40000
        self.field = {9: self.staking, 18: self.spot, 22: self.liquidity,
                      36: self.reserve, 58: self.msc}[slot]()
        assert self.next < book.HEAP + (2+list(LAYOUTS).index(slot))*0x40000

    def mapping(self, bit, entries):
        _, _, parent, keys, k, values, v, count, edges, offset = LAYOUTS[self.slot][bit]
        assert all(len(key) == k and len(value) == v for key, value in entries)
        if not entries:
            return self.ring([])
        if self.mask & (1 << bit):
            height = {1: 0, 3: 1, 7: 2, 65: 1}[len(entries)]
            return self.tree_map(entries, height, (bit, parent, keys, values, count, edges))
        # Force a split between logical row 0 and row 1. The unused row is poison.
        rows = [key.ljust(offset, b"\xab")+value for key, value in entries]
        size = len(rows)
        data = b"".join(rows[1:]) + raw(0xCB, len(rows[0])) + rows[0]
        return q(size+1) + q(self.put(data)) + q(size) + q(size)

    def indices(self, key, full):
        if key in full:
            return self.short
        return () if key == 7 or self.large else (19,)

    def staking(self):
        def record(n, bit):
            entries = []
            # Only selected records have populated inner maps. Empty maps
            # still append their count to the enclosing stream.
            for i in self.indices(n, (3, 51)):
                owners = self.short if i != 7 and (not self.large or i == 3) else ()
                balances = [(raw(j), q(i*1000+n*100+j)) for j in owners]
                value = self.mapping(bit+1, balances) + raw(n+i) + raw(n+i+1)
                entries.append((raw(i, 32), value))
            return self.mapping(bit, entries) + clock(n) + raw(0xA5, 4)

        history = self.mapping(0, [(q(i), record(i, 1)) for i in self.order])
        members = bytes(24)
        if self.large:
            members = self.tree([(raw(i, 32), b"") for i in self.short], 1,
                                ("validators", 0x160, 0, 0, 0x16A, 0x170))
        return history + record(51, 3) + q(17) + q(23) + q(29) + members

    def spot(self):
        def side(bit, left):
            owners = []
            for i in self.short:
                items = []
                for j in self.indices(i, (3,)):
                    row = bytearray(raw(i+j, 104 if left else 88))
                    base = 0 if left else 16
                    row[base+32:base+35] = bytes((i & 1, 0, int(j == 7)))
                    if j == 7:
                        row[base+24:base+32] = q(0)
                    if left:
                        row[72:84] = clock(i+j)
                    else:
                        row[8] = int(i == 3)
                    items.append((q(j), row))
                owners.append((raw(i), self.mapping(bit+1, items)))
            return self.mapping(bit, owners)

        queue = self.vector([q(i)+clock(i)+raw(i) for i in self.short])
        return queue + side(0, True) + side(2, False)

    def liquidity(self):
        rows = []
        for i in self.order:
            if i in (1, 19):
                payload = NIL + raw(0xAD, 24)
            else:
                items = [] if i == 7 else [q(int(j != 7))+q(i+j)+q(i*100+j) for j in THREE]
                payload = self.vector(items) + q(i*11)
            rows.append((q(i), payload))
        return self.mapping(0, rows) + q(13) + q(37)

    def reserve(self):
        rows = []
        for i in self.order:
            time = clock(i) if i & 1 else bytes(4)+raw(i, 8)
            value = pack("<dddQ", -0.0, -i/2, i+0.25, 1000+i) + time + raw(0xBC, 4)
            rows.append((q(i), value+q(2000+i)+q(3000+i)+pack("<d", -i-0.5)))
        return self.mapping(0, rows)

    def msc(self):
        a = self.mapping(0, [(raw(i), q(i*11)+q(int(i == 7))) for i in self.short])
        b = self.mapping(1, [(raw(i), clock(i)+bytes([int(i != 7)])+raw((170 if self.large else 200)+i)+raw(3, 3))
                             for i in self.short])
        vectors = b"".join(self.vector([q(j)+q(5*j) for j in self.short
                                        if i != 7 and (not self.large or i == 3)]) for i in THREE)
        members = bytes(24)
        if self.large:
            members = self.tree([(raw(i), b"") for i in self.short], 1,
                                ("accounts", 0, 8, 0, 0xe6, 0xe8))
        return (q(1) + pack("<d", -0.0) + vectors + q(1) + a + b + q(2) + q(1)
                + q(3) + q(4) + q(5) + q(6) + members + clock(3) + bytes([1, 0, 8, 9]))

    def corruptions(self):
        # One child for each path. Test its parent, edge, count, duplicate
        # key, and a cycle introduced into its parent's child array.
        rows = []
        for bit, layout in enumerate(LAYOUTS[self.slot]):
            _, _, parent, keys, k, values, v, count, edges, _ = layout
            node = self.at[bit]
            data = self.memory[node]
            root = unpack_from("<Q", data, parent)[0]
            assert unpack_from("<H", data, count-2)[0] == 0
            assert unpack_from("<Q", self.memory[root], edges)[0] == node
            for at in (parent, count-2, count):
                rows.append([node, at, bytes([data[at] ^ 0x80]).hex()])
            rows.append([node, keys, self.memory[root][keys:keys+k].hex()])
            rows.append([root, edges, q(root).hex()])
            for selected, tag in ((FIRST, 34), (SECOND, 50), (MSC_A, 8), (MSC_B, 12)):
                if layout == selected:
                    rows.append([node, values+tag, "02"])
        return rows


def encode(leaves):
    # Native paths already include the gaps left by unvisited destinations.
    root = {}
    for path, data in leaves:
        x = root
        for i in path[:-1]:
            x = x.setdefault(i, {})
        assert path[-1] not in x
        x[path[-1]] = ("leaf", ref.blake3(data))

    def nested(x):
        if type(x) is dict:
            assert list(x) == sorted(x)
            return ("nested", [(i, nested(child)) for i, child in x.items()])
        return x

    return ref.encode(nested(root))


def root(slots):
    assert len(slots) == 59
    rows = b"".join(b"\x92" + bytes([i]) + data for i, data in enumerate(slots))
    return ref.blake3(b"\xdc\x00\x3b" + rows).hex()


def build(native, table, large):
    reference = json.loads(SEALED.read_text(encoding="utf-8"))
    assert table["sha256"] == reference["sha256"] == book.X.SHA256
    slots = [bytes.fromhex(v[0]) for v in reference["slots"]]
    assert root(slots) == reference["roots"]["sealed"]
    out = {"sha256": book.X.SHA256, "sealed_sha256": sha256(SEALED.read_bytes()).hexdigest(),
           "slots": [], "bodies": {}}
    print("node #115", book.X.SHA256)
    entered = set()
    # Store each distinct allocation once across all representations.
    pool = {}

    def keep(data):
        return pool.setdefault(data, len(pool))

    for index, layouts in LAYOUTS.items():
        row = table["slots"][index]
        assert row["slot"] == index and int(row["box_field"], 16) == OFFSETS[index]
        pair = (int(row["method_1"], 16), int(row["method_0"], 16))
        maps = {x[0] for x in layouts}
        if index == 36:
            # The constructor's sibling jumps directly to the map visitor.
            # book.Native records calls only, so resolve this edge explicitly.
            off = native.image.offset(pair[1])
            op, disp = unpack_from("<Bi", native.image.blob, off)
            assert op == 0xe9 and {pair[1]+5+disp} == maps
            entered.update(maps)
            maps = set()
        iters = {x[1] for x in layouts}
        for method, iterator, *_ in layouts:
            # Check the direct iterator call in the tree arm.
            pc = method + 0x235
            file = native.image.offset(pc)
            opcode, rel = unpack_from("<Bi", native.image.blob, file)
            assert opcode == 0xe8 and pc+5+rel == iterator
        print("slot", index, row["box_field"], row["vtable"], *map(hex, pair))
        expected = None
        cases = []
        # Test every small representation and both large endpoints.
        count = 1 << len(layouts)
        for mask in ((0, count - 1) if large else range(count)):
            c = Fixture(index, mask, large)
            assert len(c.field) == row["type_size"]
            native.entered.clear()
            leaves, steps = native.run(c.field, c.memory, pair)
            selected = {a[1] for i, a in enumerate(layouts) if mask & (1 << i)}
            assert maps <= native.entered, maps-native.entered
            assert iters & native.entered == selected, (iters & native.entered, selected)
            entered.update(native.entered | set(pair))
            if expected is None:
                expected = leaves
            assert leaves == expected
            print(f"{mask:0{len(layouts)}b}", len(c.memory), "buffers", len(leaves), "leaves",
                  steps, "steps", *map(hex, sorted(selected)))
            cases.append([keep(c.field), [[a, keep(b)] for a, b in c.memory.items()]])
        slots[index] = encode(expected)
        out["slots"].append({"index": index, "offset": OFFSETS[index], "cases": cases,
                             "reject": c.corruptions(),
                             "leaves": [[".".join(map(str, path)), b.hex()] for path, b in expected],
                             "encoded_sha256": sha256(slots[index]).hexdigest(),
                             "root": ref.blake3(slots[index]).hex()})
    for addr in sorted(entered):
        start, end = native.image.exact_fde(addr)[:2]
        off = native.image.offset(start)
        out["bodies"][hex(start)] = [hex(end), sha256(native.image.blob[off:off+end-start]).hexdigest()]
    out["buffers"] = [b.hex() for b in pool]
    out["root"] = root(slots)
    print(len(entered), "reached FDEs")
    print("59-slot root", out["root"])
    return out


if __name__ == "__main__":
    native = book.Native()
    table = bind(native.image.blob)
    for filename in ("oracle.json", "large.json"):
        text = json.dumps(build(native, table, filename == "large.json"), indent=1) + "\n"
        oracle = HERE / filename
        if sys.argv[1:] == ["--write"]:
            oracle.write_text(text, encoding="utf-8")
        assert oracle.read_text(encoding="utf-8") == text
        print(oracle.name, sha256(text.encode()).hexdigest())
