#!/usr/bin/env python3
"""Re-derive how #115 reads four account fields of an Exchange state map.

Static: the target is only read and interpreted (tools/x86_115.py through the
trackers packet's verify.py), never executed.

1. Authenticate the target, the four field arms of jump table 0x655820, each
   arm's reader call, the inner field names and the error templates.
2. Interpret map reader 0x2fd7260 on {name: value} for every field and every
   value of values(). An accepted value must write exactly the field's frame
   slots; bytes it leaves unread are counted in the row (+left:N). Rows,
   vectors, rings and texts are read back from the memory the reader built. The
   index of every hashed map must count its rows.
3. The derived rows must equal records.tsv (or --write regenerates it); the
   Rust test src/node115-abci/tests/state_accounts.rs reads the same file.
4. Six controls must each be caught.

Added to the harness: instructions with an fs prefix (FS) read a block of
scratch memory, psllq xmm0, 0x38 is done at two more addresses (PSLLQ), the
accessor 0x3000c80 of the hash map keys returns a fixed address in it (the keys
only choose hash slots, not rows or outcomes), and the panic 0x1680e80 ends the
run with its message.
"""
import hashlib
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
_spec = importlib.util.spec_from_file_location(
    "trackers_verify", HERE.parent / "RE-012-i11358-state-file-trackers" / "verify.py")
trackers = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(trackers)
maps, small, emulate, gas, guards = trackers.maps, trackers.small, trackers.emulate, trackers.gas, trackers.guards
x86_115, entries, vectors, h = trackers.x86_115, trackers.entries, trackers.vectors, trackers.h
H, s, fixmap, fixarr, bin20, TIME, SCALARS = maps.H, maps.s, maps.fixmap, maps.fixarr, maps.bin20, maps.TIME, maps.SCALARS
EXTRA, CUSTOM, time, words = trackers.EXTRA, trackers.CUSTOM, trackers.time, trackers.words

READERS = {3: 0x315A860, 6: 0x318DB60, 18: 0x3235F10, 48: 0x3387290}
# index: (name, arm, reader call)
FIELDS = {
    3: ("agent_tracker", 0x2FD86FD, 0x2FD8722),
    6: ("sub_account_tracker", 0x2FD8C4B, 0x2FD8C70),
    18: ("spot_twap_tracker", 0x2FD8D1D, 0x2FD8D42),
    48: ("validator_l1_stream_tracker", 0x2FD80BC, 0x2FD80D7),
}
# index: the frame slots the arm writes itself; it copies the rest of fields 3 and 6 with memcpy
WRITES = {
    3: {0x8C0, 0x8D0, 0x4478, 0x4480, 0x4490},
    6: {0x8E0, 0x8F0, 0x3CF8, *range(0x3D00, 0x3D81, 16)},
    18: {0x900, 0x910, 0x1C60, 0x1C68, 0x1C78, 0x1C88, 0x1C98, 0x1CA8},
    48: {0x5C0, 0x5C8, 0x5D8, 0x5E8, 0x5F8, 0xA20, 0xA30},
}
NAMES = {
    (0x79410D, 18): "user_to_main_agent", (0x79411F, 20): "user_to_extra_agents", (0x794133, 13): "agent_to_user",
    (0x794140, 20): "address_to_nonce_set", (0x794154, 30): "user_to_pending_agent_removals",
    (0x7941E5, 20): "user_to_sub_accounts", (0x7941F9, 21): "sub_account_to_master",
    (0x79515E, 12): "running_heap", (0x79516A, 19): "user_to_id_to_state", (0x79517D, 21): "user_to_id_to_waiting",
    (0x794673, 15): "next_slice_time", (0x459FA4, 4): "user", (0x794682, 7): "twap_id", (0x795F11, 14): "risk_free_rate",
    (0x7932E8, 1): "v", (0x793F7F, 1): "a", (0x793170, 1): "s", (0x7953DD, 1): "E", (0x7948FF, 1): "S", (0x79367A, 1): "e",
    (0x793504, 1): "r", (0x794900, 1): "R", (0x794479, 1): "z", (0x79549C, 2): "sp",
}
FS = (
    0x46F9A3F, 0x46F9A4C, 0x46F9A52, 0x46FBA31, 0x46FBA3D, 0x46FBA41, 0x46FBA4B,
    0x46FBEE3, 0x46FBEEF, 0x46FBEF3, 0x46FBEFD, 0x46FC791, 0x46FC79D, 0x46FC7A2, 0x46FD3D2, 0x46FD3DF,
    0x46FD3E5, 0x46FF327, 0x46FF334, 0x46FF33A, 0x4702292, 0x470229D, 0x47022A1, 0x4706510, 0x470651C,
    0x4706520, 0x4706529, 0x4708670, 0x470867C, 0x4708680, 0x4708689, 0x470D411, 0x470D41D, 0x470D422,
    0x470ED73, 0x470ED80, 0x470ED86, 0x470F262, 0x470F26E, 0x470F273, 0x471133F, 0x471134C, 0x4711352,
    0x47121BF, 0x47121CB, 0x47121D0,
)
PSLLQ = (0x372FCCA, 0x3761DBA)
KEYS = 0x3000C80
PANIC, PANIC_TEXT, PANIC_AT = 0x1680E80, 0x7C958C, 0x6483FF8
TLS = x86_115.HEAP_BASE + 0x5000

emulate.READERS.update(READERS)
small.FIELDS = FIELDS
small.NAMES.update(NAMES)
small.TEMPLATES.update({at: name.encode() for (at, _), name in NAMES.items()})
small.TEMPLATES.update({PANIC_TEXT: b"nonce invariant"})


def _fs(image, pc):
    if image.blob[image.offset(pc)] != 0x64:
        raise SystemExit("fs prefix at %#x" % pc)
    row = x86_115.decode(lambda va, n: bytes(image.blob[image.offset(va):image.offset(va) + n]), pc + 1)
    for name in ("a", "b"):
        o = getattr(row, name, None)
        if isinstance(o, tuple) and o[0] == "m":
            setattr(row, name, o[:4] + (o[4] + TLS,) + o[5:])
    emulate.base.PC_HOOKS[pc] = lambda m, _row: m.step(row)


def _psllq(image, pc):
    """psllq xmm0, 0x38"""
    if bytes(image.blob[image.offset(pc):image.offset(pc) + 5]) != H("660f73f038"):
        raise SystemExit("psllq at %#x" % pc)

    def hook(m, _row):
        low, high = m.xmm[0] & trackers.WORD, m.xmm[0] >> 64
        m.xmm[0] = (low << 0x38 & trackers.WORD) | (high << 0x38 & trackers.WORD) << 64
        return pc + 5
    emulate.base.PC_HOOKS[pc] = hook


class Reader(maps.Reader):
    def __init__(self, image):
        super().__init__(image)
        inner = self._machine

        def keys(m):
            m.regs[x86_115.RAX] = TLS - 0x450

        def panic(m):
            at, size = m.regs[x86_115.RDI], m.regs[x86_115.RSI]
            if (at, size, m.regs[x86_115.RDX]) != (PANIC_TEXT, 2 * 15 + 1, PANIC_AT):
                raise x86_115.Halt("another panic")
            raise x86_115.Halt("nonce invariant")

        class Machine(inner):
            def __init__(m, *a, **k):
                super().__init__(*a, **k)
                for table in (m.calls, m.slots):
                    table.update({KEYS: keys, PANIC: panic})
        self._machine = Machine


_outcome = small.outcome


def outcome(index, value, res):
    if res.status.startswith("halt: nonce invariant at "):
        return "panic", "nonce invariant"
    # a cut number (cc, cd01) takes the bytes after it, so that a read can end inside the value
    left, res.left = res.left, 0
    result, detail = _outcome(index, value, res)
    if left and result == "ok":
        detail += "+left:%d" % left
    return result, detail


def values():
    a, b, c = bin20(1), bin20(2), bin20(3)
    none, empty = H("c0"), H("90")
    addresses = h(small.address_values()[::4] + SCALARS)
    times = h(maps.times_values() + SCALARS)
    names = [v.hex() for v in maps.value_encodings(19)]

    def renamed(fields, base, aliases):
        """The struct with one name replaced by its second name, and with both."""
        full = list(zip([s(f) for f in fields], base))
        out = []
        for field, alias in aliases.items():
            i = fields.index(field)
            out += [fixmap(full[:i] + [(s(alias), base[i])] + full[i + 1:]), fixmap(full + [(s(alias), base[i])]),
                    fixmap(full[:i] + [(s(alias[:-1]), base[i])] + full[i + 1:])]
        return out

    def pairs(key, odd_keys, v):
        """entries(), and a repeated key before an entry that fails."""
        one = b"\x92" + key(1) + v
        return entries(key, odd_keys, v) + [H("93") + one + one + H("c0"), H("93") + one + one, H("93") + one + one + H("92") + key(2), H("92") + one + H("92") + key(1) + H("c1"),
                                             H("92") + one + H("91") + key(1)]

    def fit(items):
        return [v for v in items if len(v) < 0xE80]
    # 3: struct AgentTracker, five sequences of [address, value]
    ways = {"v": "validUntil", "a": "address"}
    main = small.struct_values(("v", "a"), [TIME, b], [times, addresses]) + renamed(("v", "a"), [TIME, b], ways)
    extra_names, extra = ("n", "v", "a"), [s("bot"), TIME, b]
    agent = small.struct_values(extra_names, extra, [names, times, addresses]) + renamed(extra_names, extra, {**ways, "n": "name"})
    nonces = vectors(H("05"))[:1] + [H(t) for t in """9103 920305 920503 920505 93010203 93010302 93020103 93010101 94ccffcd0100ce00010000cf0000000100000000
        92cfffffffffffffffffd0ff 9200cfffffffffffffffff 910503 9205c0 920505c0 dc0003010204 c400 c40105 c4020102 c4020201 05 c0 8105c0 a161 a2fffe d40100
        c1 91 dc00 91c0 919105 91a161 91ff 91ca3f800000 91c1""".split()] + [H("dc0014") + bytes(range(1, 21)), H("dc0014") + bytes(range(1, 20)) + H("13")]
    removal = fixarr([b, TIME])
    removals = vectors(removal) + [fixarr([v]) for v in [
        fixarr([b]), fixarr([b, TIME, none]), fixarr([b, none]), empty, H("c400"), H("c40105"), fixmap([(b, TIME)])] + [
        fixarr([H(v), TIME]) for v in addresses[::3]] + [fixarr([b, H(v)]) for v in times]] + [
        fixarr([removal, fixarr([a, TIME])]), fixarr([removal, fixarr([b, s("2024-01-02T03:04:06")])]),
        fixarr([fixarr([b, s("2024-01-02T03:04:06")]), removal]),
        # an earlier time at the greater address, in both file orders
        fixarr([removal, fixarr([a, s("2024-01-02T03:04:06")])]), fixarr([fixarr([a, s("2024-01-02T03:04:06")]), removal]),
        H("dc001e") + b"".join(fixarr([bin20(i * 7 % 25), TIME]) for i in range(30))]
    inner = {
        0: [fixarr([fixarr([a, v])]) for v in main] + pairs(bin20, small.address_values()[::6], fixarr([none, c])),
        1: [fixarr([fixarr([a, fixarr([v])])]) for v in agent] + [fixarr([fixarr([a, v])]) for v in vectors(fixarr(extra))]
        + pairs(bin20, SCALARS[::4], fixarr([fixarr([s("x"), none, c])])),
        2: [fixarr([fixarr([a, H(v)])]) for v in h(small.address_values()[::2] + SCALARS)] + pairs(bin20, small.address_values()[::6], c),
        3: [fixarr([fixarr([a, v])]) for v in nonces] + pairs(bin20, SCALARS[::4], H("920305")),
        4: [fixarr([fixarr([a, v])]) for v in removals] + pairs(bin20, SCALARS[::4], empty),
    }
    f3 = [fixarr([v if j == i else empty for j in range(5)]) for i in inner for v in fit(inner[i])]
    f3 += small.struct_values(("user_to_main_agent", "user_to_extra_agents", "agent_to_user", "address_to_nonce_set",
                               "user_to_pending_agent_removals"), [fixarr([fixarr([a, fixarr([none, b])])]), empty,
                              fixarr([fixarr([b, a])]), fixarr([fixarr([b, H("920709")])]), empty], [h(SCALARS[::3])] * 5)
    # 6: struct SubAccountTracker, two sequences of [address, value]
    sub_names, sub = ("n", "s", "m"), [s("sub"), b, a]
    account = small.struct_values(sub_names, sub, [names, addresses, addresses]) + renamed(
        sub_names, sub, {"n": "name", "s": "sub_account_user", "m": "master"})
    first = [fixarr([fixarr([a, fixarr([v])])]) for v in account] + [fixarr([fixarr([a, v])]) for v in vectors(fixarr(sub))]
    first += pairs(bin20, small.address_values()[::6], empty)
    second = [fixarr([fixarr([b, H(v)])]) for v in addresses] + pairs(bin20, small.address_values()[::6], a)
    f6 = [fixarr([v, empty]) for v in fit(first)] + [fixarr([empty, v]) for v in fit(second)]
    f6 += small.struct_values(("user_to_sub_accounts", "sub_account_to_master"), [
        fixarr([fixarr([a, fixarr([fixarr(sub)])])]), fixarr([fixarr([b, a])])], [h(SCALARS)] * 2)
    # 18: running_heap (a list of TwapHeapKey), then two maps user -> twap id -> TwapState or a waiting order
    times6 = [s("2024-01-02T03:04:0%d" % i) for i in range(6)]
    key = [TIME, a, H("09")]
    heap = [fixarr([v]) for v in small.struct_values(("next_slice_time", "user", "twap_id"), key, [times, addresses, h(SCALARS + EXTRA)])]
    heap += vectors(fixarr(key)) + [fixarr([fixarr([times6[t], bin20(u), H("0%d" % i)]) for t, u, i in order]) for order in (
        [(1, 1, 1), (2, 1, 1), (3, 1, 1)], [(3, 1, 1), (2, 1, 1), (1, 1, 1)], [(1, 1, 3), (1, 1, 2), (1, 1, 1)],
        [(1, 3, 1), (1, 2, 1), (1, 1, 1)], [(1, 2, 1), (1, 1, 2)], [(1, 1, 2), (1, 2, 1)], [(2, 1, 1), (1, 2, 2)],
        [(5, 1, 1), (1, 1, 1), (4, 1, 1), (2, 1, 1), (3, 1, 1), (0, 1, 1)], [(i * 5 % 6, i % 3 + 1, i % 4) for i in range(15)])]
    schedule = [H("c3"), H("c2"), H("11"), H("a141"), H("13"), H("cb4036000000000000"), H("17")]
    trigger = [H("c3"), H("31")]
    waiting = [c, fixarr(trigger), fixarr(schedule), H("41")]
    state = [c, fixarr(schedule), H("21"), TIME, H("22"), H("23"), H("24")]
    ints, custom = h(SCALARS + EXTRA), h(SCALARS + CUSTOM)

    def at_id(v):
        return fixarr([fixarr([a, fixarr([fixarr([H("05"), v])])])])
    sides = [H(t) for t in """a141 a142 a161 a162 a3427579 a0 00 01 02 cc01 cf0000000000000001 d001 ff c0 c2 c40141 c40142 c400 c40101 90 91a141
        80 81a141c0 81a142c0 81a14105 81a141a0 81a141c1 81a141cc05 8100c0 8101c0 8102c0 81c0c0 81c40141c0 82a141c0 8181 de0001a141c0
        df00000001a142c0 de0000 d9 d905 a2fffe c402fffe a1ff ca3f800000 c1 d40100""".split()]
    waits = [fixarr(waiting[:2] + [v] + waiting[3:]) for v in small.struct_values(
        ("r", "R", "a", "s", "z", "d", "sp"), schedule, [
            h(SCALARS), h(SCALARS), ints, h(sides), custom, h(SCALARS) + guards.NUMS, custom])]
    waits += [fixarr(waiting[:1] + [v] + waiting[2:]) for v in small.struct_values(("a", "p"), trigger, [h(SCALARS), custom])]
    waits += small.struct_values(("u", "t", "s", "T"), waiting, [addresses, h(SCALARS[::3]), h(SCALARS[::3]), ints])
    states = small.struct_values(("u", "s", "t", "n", "e", "E", "S"), state, [
        addresses, h(SCALARS[::3]), ints, times, custom, custom, ints])

    def two_level(v):
        """Forms of the user map and of the id map inside it."""
        ids = pairs(lambda i: H("ce%08x" % (i * i)), SCALARS[::2], v)
        return pairs(bin20, small.address_values()[::9], empty) + [fixarr([fixarr([a, w])]) for w in ids] + [
            fixmap([(a, fixmap([(H("05"), v)])), (b, empty)])]
    f18 = [fixarr([v, empty, empty]) for v in heap]
    f18 += [fixarr([empty, v, empty]) for v in fit([at_id(v) for v in states] + two_level(fixarr(state)))]
    f18 += [fixarr([empty, empty, v]) for v in fit([at_id(v) for v in waits] + two_level(fixarr(waiting)))]
    f18 += small.struct_values(("running_heap", "user_to_id_to_state", "user_to_id_to_waiting"), [
        fixarr([fixarr(key)]), at_id(fixarr(state)), at_id(fixarr(waiting))], [h(SCALARS[::2])] * 3)
    # 48: struct ValidatorL1StreamTracker { risk_free_rate: { v: map from an address to { t, v }, m, b } }
    number, guard = H("cb3ff8000000000000"), fixarr([H("05"), H("06")])
    vote = [TIME, number]
    rate = [fixmap([(a, fixarr(vote))]), number, guard]
    f48 = [fixarr([fixarr([v] + rate[1:])]) for v in [
        fixmap([(a, w)]) for w in small.struct_values(("t", "v"), vote, [times, h(SCALARS + EXTRA) + guards.NUMS])]
        + pairs(bin20, small.address_values()[::4], fixarr([TIME, H("07")]))]
    f48 += [fixarr([v]) for v in small.struct_values(("v", "m", "b"), rate, [
        h(SCALARS), h(SCALARS + EXTRA) + guards.NUMS, h(SCALARS + [H("920500"), H("81a0c0"), H("9105"), H("c4020506")])])]
    f48 += small.struct_values(("risk_free_rate",), [fixarr(rate)], [h(SCALARS)])
    out = {3: f3, 6: f6, 18: f18, 48: f48}
    return {i: list(dict.fromkeys(small.scalars.VALUES + [v.hex() or "-" for v in SCALARS + out[i]])) for i in out}


small.VALUES = VALUES = values()
if max(len(v) for index in VALUES for v in VALUES[index]) >= 2 * 0xF00:
    raise SystemExit("value longer than the harness input buffer")


def optional_time(row, at):
    return time(row, at) if struct.unpack_from("<I", row, at)[0] else "none"


def text(memory, row):
    capacity, pointer, size = words(row)
    if size > capacity:
        raise AssertionError("string capacity")
    data = memory.bytes_at(pointer, size) if size else b""
    data.decode()
    return data.hex() or "-"


def ring(memory, at, stride):
    """The rows of a VecDeque or of a map kept as one."""
    capacity, pointer, head, length = (memory.read(at + 8 * i, 8) for i in range(4))
    if length > capacity or length and head >= capacity:
        raise AssertionError("ring %d %d %d" % (capacity, head, length))
    return [memory.bytes_at(pointer + stride * ((head + i) % capacity), stride) for i in range(length)]


def ordered(rows, key):
    keys = [key(r) for r in rows]
    if any(a >= b for a, b in zip(keys, keys[1:])):
        raise AssertionError("order")
    return rows


def indexed(memory, at, stride, key):
    """The rows of an IndexMap in insertion order: a Vec, then the hash table of its positions."""
    capacity, pointer, length, _control, mask, room, items = (memory.read(at + 8 * i, 8) for i in range(7))
    rows = trackers.vector(memory, (capacity, pointer, length), stride)
    if items != length or length and items + room > mask + 1:
        raise AssertionError("index of %d rows: %d" % (length, items))
    if len({r[key:key + 20] for r in rows}) != length:
        raise AssertionError("repeated key")
    return rows


def many(items, by="+"):
    return by.join(items) or "-"


def table(rows):
    return "%d:%s" % (len(rows), ",".join(rows))


def removal_tree(memory, node, height, length):
    """The members of a BTreeSet<(address, time)> in order; checks parents, edges, counts and order."""
    out = []

    def visit(node, height, parent, edge):
        if memory.read(node + 0x160, 8) != parent or parent and memory.read(node + 0x168, 2) != edge:
            raise AssertionError("node parent")
        n = memory.read(node + 0x16A, 2)
        if not 1 <= n <= 11:
            raise AssertionError("node length %d" % n)
        for i in range(n + 1):
            if height:
                visit(memory.read(node + 0x170 + 8 * i, 8), height - 1, node, i)
            if i < n:
                out.append(memory.bytes_at(node + 32 * i, 32))
    if length:
        visit(node, height, 0, 0)
    ordered(out, lambda r: (r[:20], struct.unpack_from("<iII", r, 20)))
    if len(out) != length:
        raise AssertionError("tree length")
    return out


def agents(memory, at):
    out = []
    for i, (stride, key) in enumerate(((64, 40), (56, 32), (48, 8), (64, 40), (56, 32))):
        rows = []
        for row in indexed(memory, at + 72 * i, stride, key):
            vec = lambda size: trackers.vector(memory, words(row[:24]), size)
            if i == 0:
                value = "%s/%s" % (optional_time(row, 0), row[12:32].hex())
            elif i == 1:
                value = many("%s/%s/%s" % (text(memory, r[:24]), optional_time(r, 24), r[36:56].hex()) for r in vec(56))
            elif i == 2:
                value = row[28:48].hex()
            elif i == 3:
                pointer = memory.read(at + 72 * i + 8, 8) + stride * len(rows)
                value = many("%d" % words(r)[0] for r in ordered(ring(memory, pointer, 8), words))
            else:
                value = many("%s/%s" % (r[:20].hex(), time(r, 20)) for r in removal_tree(memory, *words(row[8:32])))
            rows.append("%s=%s" % (row[key:key + 20].hex(), value))
        out.append(table(rows))
    return "agents:" + ";".join(out)


def subs(memory, at):
    first = ["%s=%s" % (row[32:52].hex(), many(
        "%s/%s/%s" % (text(memory, r[:24]), r[24:44].hex(), r[44:64].hex())
        for r in trackers.vector(memory, words(row[:24]), 64))) for row in indexed(memory, at, 56, 32)]
    second = ["%s=%s" % (row[8:28].hex(), row[28:48].hex()) for row in indexed(memory, at + 72, 48, 8)]
    return "subs:" + ";".join((table(first), table(second)))


def schedule_code(row, at):
    asset, size, duration, price = struct.unpack_from("<4Q", row, at)
    reduce, random, side = row[at + 32:at + 35]
    if max(reduce, random, side) > 1:
        raise AssertionError("schedule flags")
    return "%d.%d.%d.%s.%d.%016x.%s" % (reduce, random, asset, "BA"[side], size, duration, price or "none")


def twaps(memory, at):
    keys = trackers.vector(memory, [memory.read(at + 8 * i, 8) for i in range(3)], 40)
    out = [table(["%s/%s/%d" % (time(k, 8), k[20:40].hex(), words(k)[0]) for k in keys])]
    for start, stride in ((at + 0x18, 112), (at + 0x38, 96)):
        users = []
        capacity, pointer, head, length = (memory.read(start + 8 * i, 8) for i in range(4))
        for i, user in enumerate(ordered(ring(memory, start, 56), lambda r: r[:20])):
            ids = []
            for row in ordered(ring(memory, pointer + 56 * ((head + i) % capacity) + 24, stride), words_first):
                if stride == 112:
                    ids.append("%d~%s/%s/%d/%s/%d/%d/%d" % (words(row)[0], row[92:112].hex(), schedule_code(row, 8), *struct.unpack_from("<Q", row, 48),
                                                            time(row, 80), *struct.unpack_from("<3Q", row, 56)))
                else:
                    if row[16] > 1:
                        raise AssertionError("trigger flag")
                    ids.append("%d~%s/%d.%d/%s/%d" % (words(row)[0], row[72:92].hex(), row[16], words(row)[1],
                                                      schedule_code(row, 24), words(row)[8]))
            users.append("%s=%s" % (user[:20].hex(), many(ids)))
        out.append(table(users))
    return "twaps:" + ";".join(out)


def words_first(row):
    return struct.unpack_from("<Q", row, 0)[0]


def rates(memory, at):
    tag, middle = memory.read(at, 8), memory.read(at + 8, 8)
    if tag > 1:
        raise AssertionError("tag %d" % tag)
    rows = ["%s=%s/%016x" % (r[:20].hex(), time(r, 32), words(r[24:32])[0]) for r in ordered(ring(memory, at + 16, 48), lambda r: r[:20])]
    return "rate:%s;%s;bg:%d:%d" % (table(rows), "%016x" % middle if tag else "none", memory.read(at + 0x38, 8), memory.read(at + 0x30, 8))


def accepted(index, res):
    writes = {k for k in res.writes if k not in small.TEMPS}
    if writes != WRITES[index]:
        raise AssertionError("writes %s" % sorted(hex(k) for k in writes))
    at, code = {3: (0x4478, agents), 6: (0x3CF8, subs), 18: (0x1C60, twaps), 48: (0x5C0, rates)}[index]
    return code(res.m.memory, res.frame + at)


small.accepted, small.error, small.outcome = accepted, maps.error, outcome
derive, render = small.derive, small.render


def main():
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(blob).hexdigest() != small.SHA256:
        raise SystemExit("target digest mismatch")
    image = x86_115.Image(blob)
    trackers._psllq(image)
    for pc in PSLLQ:
        _psllq(image, pc)
    for pc in FS:
        _fs(image, pc)
    small.check_static(image)
    reader = Reader(image)
    rows = derive(reader, fields=FIELDS)
    records = render(rows)
    path = HERE / "records.tsv"
    if "--write" in sys.argv:
        path.write_text(records)
    elif path.read_text() != records:
        raise SystemExit("records.tsv differs from the derived rows")
    for index in FIELDS:
        by = {}
        for row in rows:
            if row[0] == index:
                by[row[4].split(":")[0]] = by.get(row[4].split(":")[0], 0) + 1
        print("field %2d %-28s %s" % (index, FIELDS[index][0], " ".join("%s=%d" % kv for kv in sorted(by.items()))))
    caught = 0

    def control(label, only="", **kw):
        """Rerun every ninth value of one field (or those holding `only`) with a change; it must differ from the records."""
        nonlocal caught
        index = kw["fields"][0]
        expected = [r for r in rows if r[0] == index and only in r[2]][::1 if only else 9]
        small.VALUES = {index: [r[2] for r in expected]}
        try:
            hit = derive(reader, **kw) != expected
        except (AssertionError, x86_115.Halt):
            hit = True
        small.VALUES = VALUES
        caught += hit
        print("control %s:" % label, "caught" if hit else "MISSED")
    for addr, byte in ((0x2FD8106, 0x02), (0x4227E20, 0x72), (0x3121F40, 0x69)):
        if blob[image.offset(addr)] != byte:
            raise SystemExit("control byte %#x" % addr)
    control("1 (0x2fd8103 field 48 Err test cmp $2 -> $3)", patches={0x2FD8106: 0x03}, fields=[48])
    control("2 (key spot_twap_trackeR)", fields=[18], rename="spot_twap_trackeR")
    control("3 (0x4227e20 nonce order test jb -> jbe)", only="920505", patches={0x4227E20: 0x76}, fields=[3])
    control("4 (0x3121f3e second name validUntil tail 'il' -> 'jl')", only=s("validUntil").hex(), patches={0x3121F40: 0x6A}, fields=[3])
    for n, old, new in ((5, "/1.0.17.A.19.", "/1.0.17.B.19."), (6, ";bg:5:6", ";bg:6:5")):
        flipped = records.replace(old, new, 1)
        hit = flipped != records and flipped != render(rows)
        caught += hit
        print("control %d (records row, %s -> %s):" % (n, old, new), "caught" if hit else "MISSED")
    if caught != 6:
        raise SystemExit("a control was missed")
    print("rows=%d fields=%d controls=6/6 OK" % (len(rows), len(FIELDS)))


if __name__ == "__main__":
    main()
