"""#115 RR04. Follow the prefix-mask GOT slot and the retainer Value/Debug pairs."""
import bisect
from collections import Counter, defaultdict
from hashlib import sha256
import lzma
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile
import numpy as np

sys.path.insert(0, "tools")
import unwind_compare_115 as u

if not __debug__:
    raise RuntimeError("enable assertions")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
t = u.load_target()
print("node #115", u.SHA256)
slot, table = 0x64df7a8, 0x93ee98
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
starts = sorted(t.fdes)
syms = defaultdict(list)
records, matches, rejected, refs = {}, {}, {}, {}
kinds = Counter()
audit = {}
with lzma.open("research/work-items/RE-002-node115-data-objects/objects.tsv.xz", "rt") as inp:
    for line in inp:
        a, n, label, compared, *_ = line.split("\t")
        if n.isdigit():
            audit[int(a, 16)] = (int(n), label, int(compared))

for path in sorted((Path(sys.argv[1]) / "release/deps").glob("hl_at_probe-*.rcgu.o")):
    o = u.Object(path.read_bytes())
    for i, (_, typ, s, x, n) in enumerate(o.syms):
        if 0 < s < len(o.sh) and typ in (1, 2) and n and not x:
            syms[o.symbol(i)].append((o, s, n))


# Dynamic symbol for the one imported GOT operand.
with open(u.TARGET, "rb") as fh:
    elf = ELFFile(fh)
    dyn = elf.get_section_by_name(".dynsym")
    rela = elf.get_section_by_name(".rela.dyn")
    imports = {r["r_offset"]: dyn.get_symbol(r["r_info_sym"]).name
               for r in rela.iter_relocations() if r["r_info_type"] == 6}


def digest(b):
    return sha256(b).hexdigest()


def read(section, a, n):
    p = t._offset(section, a)
    assert t._offset(section, a + n - 1) == p + n - 1
    return t.data[p:p+n]


def body(f):
    return t.body(f, t.fdes[f]["end"] - f)


def definition(name):
    (o, s, n), = syms[name]
    assert len(o.section(s)) == n
    return o, s


def relative(a):
    # Image.slots represents RELATIVE addends in hex and symbol imports by name.
    assert t.slots[a].startswith("0x")
    return int(t.slots[a], 16)


def compare_data(label, a, b, offsets=()):
    section = ".data.rel.ro" if offsets else ".rodata"
    raw = read(section, a, len(b))
    assert b == raw and b != read(section, a + 1, len(b))
    assert [j for j in range(len(b)) if a+j in t.slots] == list(offsets)
    if a in records:
        assert records[a] == (label, b)
        return
    records[a] = label, b
    print("data", label, hex(a), len(b), digest(b), audit.get(a), b.hex() if len(b) < 100 else "-")


def fields():
    # Exhaust terminal disp32 candidates, including unaligned fields.
    s = t.secs[".text"]
    for p in range(0, s["size"] - 3, 1 << 20):
        n = min(1 << 20, s["size"] - 3 - p)
        disp = np.ndarray((n,), "<i4", t.data, s["offset"] + p, (1,))
        va = s["address"] + p
        for i in np.flatnonzero(disp + np.arange(va + 4, va + n + 4) == slot):
            yield va + int(i)


def dest(f, k):
    return f + k + 4 + struct.unpack_from("<i", body(f), k)[0]


def compare_code(name, f):
    o, s = definition(name)
    b, raw = o.section(s), body(f)
    rel = o.relocations(s)
    mask = [(k, 4) for k in sorted(rel)]
    assert all(0 < k <= len(b)-4 and r in (2, 4, 9) for k, (r, _, _) in rel.items())
    assert len({x for k in rel for x in range(k, k+4)}) == 4*len(rel)
    if not u.same_code(b, mask, raw):
        rejected[f] = name
        print("unequal", hex(f), name, len(b), len(raw), digest(b), digest(raw))
        return False
    if f in matches:
        assert matches[f][-1] == name
        return True
    assert not u.same_code(b, mask, bytes([raw[0] ^ 1]) + raw[1:])
    assert not u.same_code(b, mask, raw[:-1])
    diff = u.differences(o.frame(s, 0), t.frame(f))
    if diff:
        assert f == 0x1439ba0 and diff == ["cfa"]
        assert o.frame(s, 0)["cfa"] == bytes(4) and t.frame(f)["cfa"] == bytes(8)
        print("unwind", hex(f), diff, o.frame(s, 0)["cfa"].hex(), t.frame(f)["cfa"].hex())
    matches[f] = len(raw), sum(x == y for x, y in zip(raw, b)), len(rel), digest(b), name
    print("match", hex(f), hex(f+len(raw)), hex(t.fdes[f]["fde"]), s, *matches[f], digest(raw), diff)
    for k, (r, i, add) in sorted(rel.items()):
        a = dest(f, k)
        sym = o.symbol(i)
        print("field", k, r, add, raw[k:k+4].hex(), hex(a), t.slots.get(a, "-"), sym)
        kinds[r] += 1
        if r == 9:
            assert add == -4
            if a == 0x64df508:
                assert sym == "memcpy" and imports[a] == "memcpy"
            else:
                assert a in t.slots
            if a in (0x64df6f0, 0x64df720, 0x64dfa50):
                target, tag = {0x64df6f0: (0x1680500, "fmt5write"),
                               0x64df720: (0x167fa70, "Formatter3pad"),
                               0x64dfa50: (0x1689b00, "Binary3fmt")}[a]
                assert tag in sym and relative(a) == target and target in t.fdes
            if "SLICE_MASKS" in sym:
                assert a == slot and relative(a) == table
            if "get_removed_mask" in sym or "is_prefix_added" in sym:
                assert relative(a) == (0x1455c80 if "get_removed_mask" in sym else 0x1455b70)
        if r == 4:
            assert add == -4 and a in t.fdes
    return True


mask_name, = [name for name in syms if "11SLICE_MASKS17h" in name]
o, s = definition(mask_name)
masks = o.section(s)
assert len(masks) == 65*32 and not o.relocations(s)
assert [a for a, ptr in t.slots.items() if ptr == hex(table)] == [slot]
assert read(".got", slot, 8) == bytes(8)
assert t.data.count(masks) == 1
print("GOT", hex(slot), hex(relative(slot)), mask_name, s)
compare_data("prefix", table, masks)
for n in range(65):
    row = masks[32*n:32*n+32]
    assert int.from_bytes(row, "little") == ((1 << (4*n))-1) << (256-4*n)
    if n in (0, 1, 15, 16, 17, 32, 48, 63, 64):
        print("row", n, row.hex())
assert read(".rodata", table+32, len(masks)) != masks
assert relative(slot+8) != table
bad = bytearray(masks)
bad[32*32] ^= 1
assert bytes(bad) != read(".rodata", table, len(masks))
sites = defaultdict(list)
for field in fields():
    f = starts[bisect.bisect_right(starts, field) - 1]
    sites[f].append(field - f)
for f, offsets in sites.items():
    ins = list(md.disasm_lite(body(f), f))
    assert sum(i[1] for i in ins) == len(body(f))
    refs[f] = {a+n-4-f: (a, m, v) for a, n, m, v in ins if a+n-4-f in offsets}
    assert sorted(refs[f]) == offsets
    for k, (a, m, v) in refs[f].items():
        assert m in ("mov", "add") and "qword ptr [rip +" in v and dest(f, k) == slot
        print("xref", hex(f), len(body(f)), k, hex(a), t.body(a, f+k+4-a).hex(), m, v)
assert (len(sites), sum(map(len, sites.values()))) == (19, 58)

# Require every mask operand of a matching specialization to land on the same slot.
users = {}
for name in sorted(syms):
    if "alloy_trie" not in name or len(syms[name]) != 1:
        continue
    o, s, size = syms[name][0]
    rel = o.relocations(s)
    offsets = sorted(k for k, (_, i, _) in rel.items() if o.symbol(i) == mask_name)
    if not offsets:
        continue
    b = o.section(s)
    for f in sites:
        if len(b) != len(body(f)) or not u.same_code(b, [(k, 4) for k in sorted(rel)], body(f)):
            continue
        assert f not in users and offsets == sites[f] and compare_code(name, f)
        users[f] = name
assert len(users) == 13 and len(set(users.values())) == 6
for f in sorted(set(sites) - set(users)):
    part = "6update17h" if len(body(f)) > 1000 else "21maybe_track_nontarget17h"
    name, = [n for n in syms if part in n and "alloy_trie" in n and
             any(syms[n][0][0].symbol(i) == mask_name
                 for _, i, _ in syms[n][0][0].relocations(syms[n][0][1]).values())]
    assert not compare_code(name, f)
print("users", len(users), sum(len(sites[f]) for f in users), "of", len(sites), 58)

# Independent target placements for leaf, branch and extension. A common body
# does not select the helper twin, the caller's direct operand does.
families = [
    (0x1433ab0, 0x1433c40, 0x1434480, 0x14343a0, 0x1433770),
    (0x1448140, 0x14482d0, 0x1448b10, 0x1448a30, 0x1447e00),
    (0x5bd59c0, 0x5bd5b50, 0x5bd63a0, 0x5bd62b0, 0x5bd5680),
]
for leaf, branch, ext, track, retain in families:
    for f in (leaf, branch, ext):
        o, s = definition(users[f])
        for k, (r, i, _) in o.relocations(s).items():
            sym = o.symbol(i)
            if r == 4 and "maybe_track_nontarget" in sym:
                assert dest(f, k) == track
            if r == 4 and "retain_unchecked" in sym:
                assert dest(f, k) == retain, (hex(f), hex(dest(f, k)))
assert users[0x14343a0] == users[0x1448a30] and dest(0x1433ab0, 301) != 0x1448a30

# One vtable from each Value::record operand, then one from its Debug operand.
# Reuse the compiled section only as a hypothesis at independently decoded VAs.
chains = {}


def pair(o, sec, v):
    if v in chains:
        assert chains[v][:2] == (o, sec)
        return
    (j, (r, i, add)), = o.relocations(sec).items()
    assert (j, r, add) == (24, 1, 0)
    compare_data("Value", v, o.section(sec), [24])
    record = relative(v+24)
    name = o.symbol(i)
    assert "6record17h" in name and compare_code(name, record)
    obj, s = definition(name)
    (k, (r, i, add)), = obj.relocations(s).items()
    assert (k, r, add) == (10, 2, -4)
    debug = dest(record, k)
    sec2 = obj.syms[i][2]
    assert obj.syms[i][3] == 0
    (j, (r, i, add)), = obj.relocations(sec2).items()
    assert (j, r, add) == (24, 1, 0)
    compare_data("Debug", debug, obj.section(sec2), [24])
    fmt = relative(debug+24)
    ok = compare_code(obj.symbol(i), fmt)
    print("chain", hex(v), hex(record), hex(debug), hex(fmt), ok)
    chains[v] = (o, sec, record, debug, fmt, ok)


maps = {"branch": [920, 1294, 1338, 1382, 1498],
        "extension": [912, 1222, 1266, 1350]}
# Inlined sites are anchors, not aligned code comparisons.
extra = {"branch": [0x468b, 0x483e, 0x486d, 0x489c, 0x4915],
         "extension": [0x33af, 0x3520, 0x354f, 0x35a3]}
large = 0x430d990
instructions = {ip-large: (n, m, arg) for ip, n, m, arg in md.disasm_lite(body(large), large)}
for mode, fields_for_event in maps.items():
    branch = mode == "branch"
    anchor = families[0][1 if branch else 2]
    o, s = definition(users[anchor])
    got = 0x64df998 if branch else 0x64df9b8
    callsite = 0x64efa48 if branch else 0x64efa60
    meta = 0x63f6228 if branch else 0x63f62f0
    assert relative(got) == callsite and relative(callsite) == meta and relative(meta+64) == callsite
    for off in ([0x460e, 0x463c] if branch else [0x3332, 0x3360]):
        n, m, arg = instructions[off]
        assert m == "mov" and "[rip" in arg and dest(large, off+n-4) == got
    for f in [family[1 if branch else 2] for family in families] + [large]:
        if f != large:
            assert users[f] == users[anchor]
            assert [dest(f, k) for k, (_, i, _) in o.relocations(s).items()
                    if "__CALLSITE" in o.symbol(i)] == [got, got]
        for k, off in zip(fields_for_event, extra[mode], strict=True):
            r, i, add = o.relocations(s)[k]
            assert (r, add, o.syms[i][3]) == (2, -4, 0)
            sec = o.syms[i][2]
            if f == large:
                n, m, arg = instructions[off]
                assert m == "lea" and "[rip" in arg
                field = off+n-4
            else:
                field = k
            a = dest(f, field)
            print("event", mode, hex(f), k, field, hex(a), hex(got), hex(callsite), hex(meta))
            if k == fields_for_event[0]:
                compare_data("message", a, o.section(sec))
            else:
                pair(o, sec, a)
        if f == large:
            continue
        k = 1840 if branch else 1646
        r, i, add = o.relocations(s)[k]
        assert (r, add) == (2, -4)
        sec = o.syms[i][2]
        a = dest(f, k)
        compare_data("Location", a, o.section(sec), [0])
        assert struct.unpack("<QQII", o.section(sec)) == (0, 70, 284 if branch else 220, 17)
        (j, (r, i, add)), = o.relocations(sec).items()
        assert (j, r, add) == (0, 1, 0)
        path = o.section(o.syms[i][2])[o.syms[i][3]:][:70]
        assert path.endswith(b"alloy-trie/src/proof/retainer.rs")
        assert relative(a) == 0x44f033
        compare_data("path", relative(a), path)

# The data bytes alone cannot order these wrappers. A swapped callback
# still matches the wrapper code, but the next edge reaches another fmt.
va, vb = 0x63f4dd0, 0x63f4df0
ra, rb = chains[va][2], chains[vb][2]
assert records[va] == records[vb] and ra != rb and matches[ra][3] == matches[rb][3]
assert dest(rb, 10) != chains[va][3]
assert len(body(relative(dest(rb, 10)+24))) != len(body(chains[va][4]))
print("swap rejected", hex(ra), hex(rb), hex(dest(ra, 10)), hex(dest(rb, 10)))
assert len(chains) == 16 and sum(c[-1] for c in chains.values()) == 12
assert matches.keys().isdisjoint(rejected)
assert len(matches) == 35 and len(rejected) == 10
totals = Counter()
for label in sorted(set(x for x, _ in records.values())):
    rows = [(a, b) for a, (key, b) in records.items() if key == label]
    assert all(audit[a][0] == len(b) for a, b in rows)
    subtotal = Counter(records=len(rows), size=sum(len(b) for _, b in rows),
                       previously_compared=sum(audit[a][2] for a, _ in rows))
    print("audit", label, dict(subtotal))
    totals.update(subtotal)
print("all data", dict(totals))
length, raw, reloc = (sum(x[i] for x in matches.values()) for i in range(3))
print("code", len(matches), "hashes", len({x[3] for x in matches.values()}),
      "size", length, "raw", raw, "outside", length-4*reloc, "fields", reloc, dict(kinds),
      "raw bodies", sum(x[0] == x[1] for x in matches.values()), "unequal", len(rejected))
