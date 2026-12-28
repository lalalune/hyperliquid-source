#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: the /info replies `perpDexs` and `perpDexLimits` of node #115 for deployed DEXes.

Reads the pinned ELF as data; nothing of it is executed. Builds the registry rows, their schema
boxes and the per-DEX funding rows in the memory of tools/x86_115.py, then interprets
- the collector 0x294b8d0 with the row projection 0x2f14cd0, and the reply writer behind 0x2f00c30;
- the reader 0x297b8c0 with the name lookup 0x446af70, and the same writer.
Served: the allocator, memcpy, memset and bcmp. Prints the observations and writes vectors.json,
which the test of `hl-node` compares with its own replies.
"""
import importlib.util
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


D = load("dex_refusal", "RE-015-i3921-dex-refusal-115/replay.py")
R, X, require = D.R, D.X, D.require

# tools/x86_115.py has no `movhpd [mem], xmm` (66 REX 0F 17), which 0x297bb09 uses. This packet decodes
# it as the store of the low half (0F 13) and then writes the high half.
_decode, _step = X.decode, X.Machine.step


def decode(read, va):
    code = read(va, 4)
    if code[0] == 0x66 and code[1] & 0xF0 == 0x40 and code[2:4] == b"\x0f\x17":
        row = _decode(lambda at, n: bytes(0x13 if at + i == va + 3 else b for i, b in enumerate(read(at, n))), va)
        return X.Insn(va, row.size, "movhpd store", row.a, row.b, width=8)
    return _decode(read, va)


def step(self, row):
    if row.op != "movhpd store":
        return _step(self, row)
    self.memory.write(self.address(row.a), 8, self.xmm[row.b[1]] >> 64)
    return row.next


X.decode, X.Machine.step = decode, step

COLLECT, PROJECT, LIMITS, SELECTOR = 0x294B8D0, 0x2F14CD0, 0x297B8C0, 0x2F00C30
RESPONSE = R.BODY_PTR, R.BODY_DATA, R.HDR_ENTRIES_PTR, R.HDR_INDICES_PTR
ROW, FUNDING_ROW, OUT_ROW = 0x510, 0x200, 0x110
FUNDING_MAPS = 0x60, 0xA8, 0xF0  # multiplier, interest rate, clamp: owner +0x18 with its maps at +0x48, +0x90, +0xd8
TEMPLATE = HERE.parent / "RE-007-i3920-dex-creation-success/row-template.txt"
MAIN = 1 << 63
MEMCMP, BCMP, MARK = 0x64DFB50, 0x64DF9F8, 0xFEED2000
MAP_U64_U64 = dict(leaf=0xC0, key=8, val_at=0x60, val=8, pidx=0xB8, len=0xBA)

OWNER, ORACLE, OTHER = (bytes([n]) * 20 for n in (1, 8, 9))


def dex(name, full, updater, assets, caps, subs, limits, shape="ring", fee=None, deployer=OWNER, funding=()):
    return dict(name=name, full=full, updater=updater, assets=assets, caps=caps, subs=subs, limits=limits,
                shape=shape, fee=fee, deployer=deployer, funding=funding)


LIMITS_A = (50_000_000_000_000, 100_000_000_000, 5_000_000_000_000)
XYZ = dex("xyz", "Test market", ORACLE, ["xyz:AA"], [], [(9, [ORACLE])], LIMITS_A)
SIGNER, SECOND = b"\x5d" * 20, b"\x0e" * 20
CASES = {
    # What the signed blocks of the test of hl-node create.
    "signed": [None, dex(
        "xyz", "Test market", ORACLE, ["xyz:ZZ", "xyz:AA"], [(10_000, 3_500_000), (10_001, 1_000_000)],
        [(9, [ORACLE]), (14, [SECOND])], (11, 12, 13), deployer=SIGNER),
        dex("abc", "Test market", ORACLE, ["abc:BTC"], [], [(9, [ORACLE])], (11, 12, 13), deployer=SECOND)],
    # No action that hl-node runs writes these maps; the case shows which map is which member.
    "funding maps": [None, dex("xyz", "x", None, ["xyz:B", "xyz:A"], [], [], LIMITS_A, funding=(
        [(10_000, 2.5), (10_001, 0.5)], [(10_001, 0.0001)], [(10_000, 0.01)]))],
    "main only": [None],
    "a new DEX": [None, XYZ],
    "no oracle updater": [None, dex("abc", "", None, ["abc:Q"], [], [], LIMITS_A)],
    "caps of two of three assets": [None, dex(
        "xyz", "Test market", ORACLE, ["xyz:AA", "xyz:BB", "xyz:CC"],
        [(10_000, 1_000_000_000_000), (10_002, 1_234_567)], [(9, [ORACLE])], LIMITS_A)],
    "two DEXes and sub-deployers": [None, XYZ, dex(
        "abc", 'a "b"\\', None, ["abc:Q"], [(20_000, 1)],
        [(8, [OTHER, bytes([10]) * 20]), (12, [OTHER]), (3, [OTHER])], (1, 2, 3))],
    "a fee recipient, and the maps as trees": [None, dex(
        "xyz", "Test market", ORACLE, ["xyz:AA", "xyz:BB"], [(10_000, 5_000_000), (10_001, 2**53 + 1)],
        [(9, [ORACLE])], (2**64 - 1, 0, 999_999), "tree", OTHER)],
    # The name of a cap whose asset the DEX does not have is empty.
    # The coin list has the order of the names, not of the assets.
    "caps of assets out of name order": [None, dex(
        "xyz", "x", None, ["xyz:ZZ", "xyz:B", "xyz:AA"], [(10_000, 1_000_000), (10_001, 2_000_000), (10_002, 3_000_000)],
        [], LIMITS_A)],
    "a cap of an unknown asset": [None, dex(
        "xyz", "x", None, ["xyz:AA"], [(10_001, 7_000_000), (20_000, 8_000_000)], [], LIMITS_A)],
}


def memcmp(m):
    size = m.regs[X.RDX]
    a, b = (m.memory.bytes_at(m.regs[r], size) if size else b"" for r in (X.RDI, X.RSI))
    m.regs[X.RAX] = 0 if a == b else 1 if a > b else 0xFFFFFFFF


class World:
    def __init__(self, image, rows, patches=None):
        self.run = D.Run(image, patches)
        self.m, self.heap = self.run.m, self.run.heap
        self.m.memory.statics[MEMCMP] = self.m.memory.statics[BCMP] = MARK
        self.m.slots[MARK] = memcmp
        self.m.real |= {0x2F18A60, 0x2B91F90, 0x4716880}
        self.b = R.Builder(self.m, self.heap)
        self.mem = mem = self.m.memory
        self.state = self.block(0x5000)
        self.rows = self.block(ROW * len(rows))
        funding = self.block(FUNDING_ROW * len(rows))
        for i, row in enumerate(rows):
            self.row(self.rows + ROW * i, i, row)
            # As the constructor 0x44d9510 leaves it, three empty index maps, unless the case has entries.
            for at, entries in zip(FUNDING_MAPS, (row or {}).get("funding") or ((), (), ())):
                data = b"".join(struct.pack("<QQd", 0xA5, key, value) for key, value in entries)
                place = self.block(len(data)) if data else 8
                mem.put_bytes(place, data) if data else None
                mem.put_bytes(funding + FUNDING_ROW * i + at, struct.pack("<3Q", len(entries), place, len(entries)))
        for at, stride_rows in (0x1330, self.rows), (0x4630, funding):
            mem.put_bytes(self.state + at, struct.pack("<3Q", len(rows), stride_rows, len(rows)))
        self.count, self.scratch, self.state_blocks = len(rows), set(), set(self.heap.live)

    def place(self, size):
        """A block of the caller, which the target does not free."""
        at = self.block(size)
        self.scratch.add(at)
        return at

    def block(self, size):
        at = self.heap.take(size)
        self.mem.put_bytes(at, b"\0" * size)
        return at

    def u64_map(self, dst, shape, pairs):
        if shape == "tree":
            def put(k, v, e):
                self.mem.write(k, 8, e[0])
                self.mem.write(v, 8, e[1])
            tree = R.btree(self.b, MAP_U64_U64, pairs, put)
            self.mem.put_bytes(dst, struct.pack("<4Q", MAIN, *tree))
            return
        cap = max(4, len(pairs)) if pairs else 0
        head = cap - 1 if cap else 0  # the entries wrap around the end of the ring
        ring = self.block(16 * cap) if cap else 8
        for i, (key, value) in enumerate(pairs):
            self.mem.put_bytes(ring + 16 * ((head + i) % cap), struct.pack("<2Q", key, value))
        self.mem.put_bytes(dst, struct.pack("<4Q", cap, ring, head, len(pairs)))

    def row(self, at, pdi, row):
        mem = self.mem
        mem.write(at + 0x50, 8, pdi)
        if row is None:
            mem.write(at + 0x378, 8, MAIN)
            return
        assets = self.block(0x20 * len(row["assets"]))
        for i, name in enumerate(row["assets"]):
            self.b.string(assets + 0x20 * i, name.encode())
        mem.put_bytes(at, struct.pack("<3Q", len(row["assets"]), assets, len(row["assets"])))
        mem.put_bytes(at + 0x478, struct.pack("<3Q", *row["limits"]))
        schema = self.block(0xB0)
        mem.write(at + 0x4A0, 8, schema)
        self.b.string(schema, row["name"].encode())
        self.b.string(schema + 0x18, row["full"].encode())
        self.u64_map(schema + 0x30, row["shape"], row["caps"])
        subs = [(tag, [u.hex() for u in users]) for tag, users in row["subs"]]
        shape = R.TREE if row["shape"] == "tree" else R.RING(max(4, len(subs)) if subs else 0, 0)
        R.sub_deployers_map(self.b, schema + 0x50, shape, subs)
        mem.put_bytes(schema + 0x70, row["deployer"])
        for place, user in (0x84, row["updater"]), (0x99, row["fee"]):
            mem.put_bytes(schema + place, bytes([user is not None]) + (user or bytes(20)))

    def reply(self, tag, payload):
        """The body that the writer makes of a reply; it must free all that the reply owns."""
        mem = self.mem
        reply, out = self.block(0x130), self.block(0x80)
        mem.write(reply, 8, tag)
        mem.put_bytes(reply + 8, payload)
        require(self.m.run(SELECTOR, {X.RDI: out, X.RSI: reply}) == out, "selector")
        text, shared, entries, indices = (mem.read(out + place, 8) for place in RESPONSE)
        left = set(self.heap.live) - self.state_blocks - self.scratch - {reply, out, text, shared, entries, indices}
        require(not left, f"the reply is freed: {len(left)} blocks left")
        return mem.read(out + R.STATUS, 2), mem.bytes_at(text, mem.read(out + R.BODY_LEN, 8)).decode()


def perp_dexs(image, rows, patches=None):
    world = World(image, rows, patches)
    mem, count = world.mem, world.count
    source, sink, length = world.place(0x18), world.place(0x18), world.place(8)
    out = world.heap.take(OUT_ROW * count)
    mem.put_bytes(source, struct.pack("<3Q", world.rows, world.rows + ROW * count, world.state))
    mem.put_bytes(sink, struct.pack("<3Q", length, 0, out))
    world.m.run(COLLECT, {X.RDI: source, X.RSI: sink})
    require(mem.read(length, 8) == count, "one reply row for a registry row")
    require(rows == [None] or PROJECT in world.m.seen, "projection interpreted")
    return world.reply(37, struct.pack("<3Q", count, out, count))


def limits(image, rows, name, patches=None):
    world = World(image, rows, patches)
    query, out = world.place(0x18), world.place(0x80)
    world.b.string(query, name.encode())
    world.m.run(LIMITS, {X.RDI: out, X.RSI: query, X.RDX: world.state})
    tag = world.mem.read(out, 2)
    if tag != 0x1A2:
        return tag
    return world.reply(38, world.mem.bytes_at(out + 8, 0x38))


CONTROLS = [
    (0x294B98F, 0x75, "a created DEX is written as null"),
    (0x297BA6F, 0x78, "another word as oiSzCapPerPerp"),
    (0x2EEB7F7, 0x58, "the asset is compared with another word than the index of the DEX"),
    (0x2F14F03, 0x98, "another map as assetToFundingMultiplier"),
    (0x297B914, 0x80, "Main has limits"),
]


def new_funding_row():
    """The three maps in the row that the interpreted constructor made for a new DEX."""
    words = {}
    for line in TEMPLATE.read_text(encoding="utf-8").splitlines():
        if line.startswith("+"):
            at, *values = line.split()
            words.update((int(at, 16) + 8 * k, value) for k, value in enumerate(values))
    return [[words[at + 8 * k] for k in range(3)] for at in FUNDING_MAPS]


def replies(image, patches=None):
    out = []
    for name, rows in CASES.items():
        names = ["", "x", *(row["name"] for row in rows[1:])]
        status, body = perp_dexs(image, rows, patches)
        require(status == 200, "status of perpDexs")
        answers = {dex: limits(image, rows, dex, patches) for dex in names}
        out.append((name, rows, body, answers))
    return out


def plain(value):
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {key: plain(item) for key, item in value.items()}
    return [plain(item) for item in value] if isinstance(value, (list, tuple)) else value


def main():
    image = X.load_image()
    maps = new_funding_row()
    print("the funding maps of a new DEX (capacity, pointer, length):", *(",".join(m) for m in maps))
    require(all([int(word, 16) for word in m] == [0, 8, 0] for m in maps), "empty maps")
    found, vectors = replies(image), []
    for name, rows, body, answers in found:
        print(f"{name}\n  perpDexs 200 {body}")
        for dex, answer in answers.items():
            print(f"  perpDexLimits {dex!r}", f"error {answer:#x}" if isinstance(answer, int) else "%d %s" % answer)
            require((dex == "x") == (answer == 0x156), "only an unknown name is an error")
        vectors.append(dict(case=name, rows=plain(rows), perpDexs=body, perpDexLimits={
            dex: answer[1] for dex, answer in answers.items() if not isinstance(answer, int)}))
    text = json.dumps(vectors, indent=1) + "\n"
    if "--write" in sys.argv:
        (HERE / "vectors.json").write_text(text, encoding="utf-8")
    require((HERE / "vectors.json").read_text(encoding="utf-8") == text, "vectors.json")
    for at, value, name in CONTROLS:
        require(image.blob[image.offset(at)] != value, name)
        try:
            same = replies(image, {at: value}) == found
        except (X.EvidenceError, X.Halt, X.Panicked, R.Fail, SystemExit):
            same = False
        require(not same, "rejected: " + name)
        print(f"control {at:#x}={value:#x}, {name}: rejected")


if __name__ == "__main__":
    main()
