#!/usr/bin/env python3
"""RE-008 #3928. Interpret the #115 register and unregister arms with three populated B-trees."""
import argparse
import importlib.util
import pathlib
import struct

HERE = pathlib.Path(__file__).resolve().parent
ROOT = pathlib.Path.cwd()


def sibling(name):
    path = ROOT / "research/work-items" / ("RE-008-i3928-" + name + "-emulation") / "emulate.py"
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


life = sibling("lifecycle-body")
tree = sibling("reward-distribution-btree")
from x86_115 import RDI, RSI, RDX, RCX, R8, R9, SHA256, decode, load_image  # noqa: E402

# map offset -> (value stride, keys, values, parent, parent index, length, first edge).
# Unlike +0x10 and +0xd0, the +0x288 tree stores keys BEFORE values.
LAYOUT = {
    0x10: (16, 0xb8, 0, 0xb0, 0x194, 0x196, 0x198),
    0xd0: (88, 0x3d0, 8, 0, 0x4ac, 0x4ae, 0x4b0),
    0x288: (28, 8, 0xe4, 0, 0x218, 0x21a, 0x220),
}
REAL = {0x37c8560, 0x37087b0, 0x3518940, 0x3711030, 0x3517560, 0x3708660, 0x34d3d80,
        0x3712d20, 0x35b7200, 0x3903310, 0x35bc320, 0x3902540, 0x35bbdf0,
        0x35a48a0, 0x35a7830, 0x35aec60}


def key(i, prefix=0x51):
    return bytes([prefix]) * 18 + i.to_bytes(2, "big")


def ip(i):
    return bytes([8, 8]) + i.to_bytes(2, "big")


def put(h, st, offset, rows):
    size, k, v, parent_at, ix, length, edges = LAYOUT[offset]
    mem = h.m.memory

    def node(shape, parent, index):
        entries, children = shape
        n = len(entries)
        assert (5 if parent else 1) <= n <= 11
        total = edges + (96 if children else 0)
        p = h.alloc(total, 8)
        mem.put_bytes(p, bytes(total))
        mem.write(p + parent_at, 8, parent)
        mem.write(p + ix, 2, index)
        mem.write(p + length, 2, n)
        for j, (owner, value) in enumerate(entries):
            assert len(owner) == 20 and len(value) == size
            mem.put_bytes(p + k + 20 * j, owner)
            mem.put_bytes(p + v + size * j, value)
        for j, child in enumerate(children or []):
            mem.write(p + edges + 8 * j, 8, node(child, p, j))
        return p

    height = tree.min_height(len(rows))
    root = node(tree.split(rows, height), 0, 0)
    mem.put_bytes(st + offset, struct.pack("<4Q", life.MIN, root, height, len(rows)))


def read(mem, st, offset):
    size, k, v, parent_at, ix, length, edges = LAYOUT[offset]
    tag, root, height, count = struct.unpack("<4Q", mem.bytes_at(st + offset, 32))
    assert tag == life.MIN and height <= 3
    result = []
    visited = set()

    def walk(p, depth, parent, index):
        assert p not in visited and mem.read(p + parent_at, 8) == parent
        visited.add(p)
        assert not parent or mem.read(p + ix, 2) == index
        n = mem.read(p + length, 2)
        assert (5 if parent else 1) <= n <= 11
        for j in range(n + 1):
            if depth:
                walk(mem.read(p + edges + 8 * j, 8), depth - 1, p, j)
            if j < n:
                owner = mem.bytes_at(p + k + 20 * j, 20)
                value = mem.bytes_at(p + v + size * j, size)
                result.append((owner, value))

    walk(root, height, 0, 0)
    assert len(result) == count
    assert [k for k, _ in result] == sorted(set(k for k, _ in result))
    return dict(result), len(visited)


def fixture(h, arm, profiles_n, active_n, time_n, actor, commission, ip_index, total):
    c = life.base(vals=[], profile=dict(signer=1, ip=ip(ip_index), comm=commission))
    st, out, args, chains = life.build(h, c, arm)
    mem = h.m.memory
    mem.put_bytes(args["r8"], key(actor))
    if arm == "register":
        mem.put_bytes(args["r9"] + 0x3c, key(actor, 0xb1))
    if total:
        row = key(actor) + bytes(36) + struct.pack("<Q", total)
        mem.put_bytes(st + 0x110, h.ring([row], 0x40))
    active = [(key(i), struct.pack("<QQ", i, 2 * i)) for i in range(1, active_n + 1)]
    profiles = []
    for i in range(1, profiles_n + 1):
        p = life.profile_bytes(h, life.V(1, 1, ip=ip(i)))
        profiles.append((key(i), p[:0x3c] + key(i, 0xb1) + p[0x50:]))
    t = life.jb.time_bytes(life.T0) + life.jb.time_bytes(life.EPOCH) + bytes(4)
    times = [(key(i), t) for i in range(1, time_n + 1)]
    for offset, rows in zip(LAYOUT, (active, profiles, times)):
        put(h, st, offset, rows)
    return st, out, args, chains


def cases():
    def add(case, n, actor, *, active=None, times=None, comm=100, address=None):
        return (case, "register", n, active or n, times or n, actor, comm,
                actor if address is None else address, 0)

    def remove(case, actor, total=0):
        return case, "unregister", 1000, 1000, 1000, actor, 0, 0, total

    return [
        add("full_root_split", 143, 0),
        add("under_split_low", 999, 0),
        add("under_append_high", 999, 1000, comm=10000),
        add("under_replace_stale_time", 999, 1000, times=1000),
        add("under_replace_stale_profile", 999, 999, active=998),
        add("under_conflicting_active", 999, 1000, active=1000),
        add("under_duplicate", 999, 143),
        add("under_invalid_commission", 999, 0, comm=10001),
        add("under_ip_last", 999, 1000, address=999),
        add("under_ip_root", 999, 1000, address=143),
        add("cap", 1000, 0),
        add("cap_before_duplicate", 1000, 143),
        add("cap_before_profile", 1000, 0, comm=10001),
        add("cap_without_active", 1000, 1000, active=999),
        add("over_cap", 1001, 1002),
        remove("remove_first", 1),
        remove("remove_root_separator", 143),
        remove("remove_last", 1000),
        remove("remove_missing", 1001),
        remove("remove_blocked", 143, 1),
        remove("blocked_before_missing", 1001, (1 << 64) - 1),
    ]


def check_post(h, st, before, after, action, actor):
    """Accept only unchanged, registration or removal deltas. No status-based selection."""
    mem = h.m.memory
    owner, signer = key(actor), key(actor, 0xb1)
    (a0, p0, _), (a, p, t) = before, after
    for old, new in zip(before, after):
        assert {k: v for k, v in old.items() if k != owner} == {k: v for k, v in new.items() if k != owner}
    root, height, count = struct.unpack("<3Q", mem.bytes_at(st + 0x180, 24))
    assert not height
    jailed = life.jb.read_set_leaf(h.m, root) if root else []
    assert len(jailed) == count
    retired = h.read_ring(st + 0x1e8, 0x38)
    if owner in p0 and owner not in p:
        assert owner not in a and owner not in t and jailed == [signer]
        assert len(retired) == 1 and retired[0][:20] == signer and retired[0][32:52] == owner
        return "removed", struct.unpack_from("<Q", retired[0], 24)[0]
    assert not jailed and not retired
    if before == after:
        return "unchanged", 0
    assert owner not in a0 and a[owner] == bytes(16)
    assert p[owner][:81] == action
    assert t[owner][:25] == life.jb.time_bytes(life.NOW) + life.jb.time_bytes(life.EPOCH) + b"\0"
    return "registered", 0


def trial(image, case, patches=None):
    h = life.Harness(image, patches)
    h.m.real |= REAL
    h.m.seen = set()
    st, out, args, chains = fixture(h, *case[1:])
    mem = h.m.memory
    old = [read(mem, st, m) for m in LAYOUT]
    totals = h.read_ring(st + 0x110, 0x40)
    state = mem.bytes_at(st, 0x400)
    action = mem.bytes_at(args["r9"], 81)
    regs = {RDI: out, RSI: st, RDX: args["rdx"], RCX: args["rcx"], R8: args["r8"], R9: args["r9"]}
    ret = h.m.run(life.BODY[0], regs)
    assert ret == out and all(v == life.CHAIN for v in chains)
    status = mem.read(out, 2)
    new = [read(mem, st, m) for m in LAYOUT]
    assert totals == h.read_ring(st + 0x110, 0x40)
    change, stamp = check_post(h, st, [x[0] for x in old], [x[0] for x in new], action, case[5])
    if change == "unchanged":
        assert state == mem.bytes_at(st, 0x400)
    delta = [b - a for (_, a), (_, b) in zip(old, new)]
    active, profiles, times = (len(x[0]) for x in new)
    row = (*case, hex(status), change, stamp, profiles, active, times, *delta, len(chains), h.m.steps)
    return row, h.m.seen


# Each control must complete, with the selected status differing from the original.
CONTROLS = [
    ("under_split_low", 0x3c3d5df, 0x86, 0x82),       # jbe -> jb
    ("cap", 0x3c3d5da, 0xe7, 0xe8),                  # 999 -> 1000
    ("cap_before_profile", 0x3c3d5f5, 0x96, 0x97),   # wrong tag
    ("under_conflicting_active", 0x3c3d5d6, 0xe8, 0x28),  # count active instead
    ("remove_blocked", 0x3c3dad2, 0x74, 0x75),       # reverse zero test
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Run without -O")
    image = load_image()
    life.check_static(image)
    for start in REAL:
        image.exact_fde(start)
    print("RE-008-i3928-pair23-A-staking-behavior", SHA256)
    fields = ("case arm profiles active times actor commission ip_index total tag change round "
              "profiles_after active_after times_after active_nodes_delta profile_nodes_delta "
              "time_nodes_delta selectors steps")
    rows = ["\t".join(fields.split())]
    seen, baseline = set(), {}
    for case in cases():
        row, path = trial(image, case)
        rows.append("\t".join(map(str, row)))
        baseline[case[0]] = case, row[9]
        seen.update(path)
    print("cases", len(baseline))
    for start in sorted((REAL | set(life.REAL) | {life.BODY[0]}) & seen):
        print("entered", "%#x..%#x" % image.exact_fde(start))
    # Record reached instruction bytes from the authenticated, unmodified image.
    for va in (0x3c3d5d3, 0x3c3d5de, 0x3c3d5f0, 0x3c3d85f, 0x3c3aaf3, 0x3c3d911, 0x3c3d96f,
               0x3c3d9c0, 0x3c3ef96, 0x3c3efef, 0x3c3dad2, 0x3c3dadc, 0x3c3df4e, 0x3c3e28c,
               0x3c3e5a4, 0x3c3e77b, 0x3c3e788, 0x3518c8c, 0x3518cc5, 0x3518d27, 0x3518d2e):
        assert va in seen
        at = image.offset(va)
        op = decode(lambda p, n: image.blob[at+p-va:at+p-va+n], va)
        print("anchor %#x" % va, image.blob[at:at + op.size].hex(), op.op)
    for name, va, old, new in CONTROLS:
        assert image.blob[image.offset(va)] == old
        case, tag = baseline[name]
        changed, path = trial(image, case, {va: new})
        assert tag != changed[9]
        print("control", name, "%#x: %02x -> %02x" % (va, old, new), tag, "->", changed[9])
    text = "\n".join(rows) + "\n"
    output = HERE / "vectors.tsv"
    if args.write:
        output.write_text(text)
    elif output.read_text() != text:
        raise SystemExit("vectors.tsv differs")
    print("vectors.tsv", "written" if args.write else "matches")


if __name__ == "__main__":
    main()
