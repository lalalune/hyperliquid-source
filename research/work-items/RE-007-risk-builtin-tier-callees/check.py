"""RE-007 #3916. Compare one initializer's direct and nested call targets."""
# SPDX-License-Identifier: MIT
# Slot expectations and Location checks adapted from RE-002-i3929-elf-margin-init/check.py.
from collections import defaultdict
from pathlib import Path
import struct
import sys

sys.path.insert(0, "research/work-items/RE-007-risk-builtin-tier-init")
from verify import CELL, EDGES, END, VA, ELFFile, decode, dest, iterator, sha, u

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
t = u.load_target()
print("node #115", u.SHA256)
imports = {0x64df508: "memcpy", 0x64df568: "memmove"}
got = {
    0x64df480: (0x6355830, "_rjem_malloc"), 0x64df4a0: (0x635de30, "_rjem_sdallocx"),
    0x64df580: (0x635a790, "_rjem_rallocx"), 0x64df588: (0x635a7a0, "_rjem_realloc"),
    0x64df590: (0x63577f0, "_rjem_mallocx"), 0x64df498: (0x141e264, "12handle_error"),
    0x64df490: (0x141e251, "18handle_alloc_error"), 0x64df4c0: (0x1680cab, "16panic_in_cleanup"),
    0x64df830: (0x1680c10, "13unwrap_failed"), 0x64df730: (0x1680e60, "5panic"),
    0x64df570: (0x16817e0, "16slice_index_fail"),
}
got[0x64e9120] = (0x36eac80, "14driftsort_main")
relative = {}
with open(u.TARGET, "rb") as stream:
    elf = ELFFile(stream)
    dyn = elf.get_section_by_name(".dynsym")
    imported = {}
    for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
        a = r["r_offset"]
        if r["r_info_type"] == 8:
            relative[a] = r["r_addend"]
        if a in imports:
            assert r["r_info_type"] == 6 and not r["r_addend"]
            imported[a] = dyn.get_symbol(r["r_info_sym"]).name
assert imported == imports and relative[CELL] == VA and t.fdes[VA]["end"] == END
for slot, (address, _) in got.items():
    assert relative[slot] == address and address in t.fdes

# Only unambiguous direct object edges are traversed. Each key is a node FDE.
direct = {0x370dff0, 0x3db1bd0, 0x3cc5bd0, 0x38f0b50, 0x38f1390}
nested = {0x3511390, 0x39077c0, 0x43bd910, 0x3d9a120, 0x4565590,
          0x4370370, 0x43bd550, 0x451fd30}
large = 0x387b360
by_size = defaultdict(list)
for va, record in t.fdes.items():
    by_size[record["end"] - va].append(va)


def data(section, va, n):
    off = t._offset(section, va)
    assert t._offset(section, va+n-1) == off+n-1
    return t.data[off:off+n]


def placement(caller, offset, body):
    va = dest(body, offset, caller)
    if (caller == 0x3db1bd0 and offset in (279, 423, 536, 583, 663)) or (
            caller == 0x38f0b50 and offset == 119):
        assert va == 0x39077c0
    return va


def bulk_calls(b, raw):
    # Pair instructions for diagnostics only. Do not stitch or mask these bodies.
    compiled, node = decode(b), decode(raw)
    for (k, a), (j, z) in zip(compiled.items(), node.items(), strict=True):
        assert j == k + (k > 338)
        assert a.mnemonic == z.mnemonic
        if k == 338:
            assert a.bytes[0] == 0xe8 and z.bytes[:2] == bytes.fromhex("ff15")
        elif a.mnemonic.startswith("j"):
            target = a.operands[0].imm
            assert a.size == z.size and z.operands[0].imm == target + (target > 338)
        elif a.mnemonic == "call":
            assert a.size == z.size and a.bytes[:-4] == z.bytes[:-4]
        else:
            assert a.bytes == z.bytes


def compare(folder, reuse):
    extra = {0x3d7be90, 0x3564290} if reuse else set()

    units = [u.Object(p.read_bytes()) for p in sorted(folder.glob("init.margin.*.rcgu.o"))]
    symbols = defaultdict(set)
    functions = set()
    for o in units:
        for i, (_, _, sec, offset, _) in enumerate(o.syms):
            if 0 < sec < len(o.sh) and not offset:
                symbols[o.symbol(i)].add((o, sec))
        for names, sec, offset, n in o.functions():
            if not offset and len(o.section(sec)) == n:
                functions.add((o, sec))

    def resolve(o, i):
        _, _, sec, offset, _ = o.syms[i]
        assert not offset
        if sec:
            return o, sec
        hit, = symbols[o.symbol(i)]
        return hit

    def constant(o, i, va):
        owner, sec = resolve(o, i)
        b = owner.section(sec)
        if va not in relative:
            assert not owner.relocations(sec)
            assert b == data(".rodata", va, len(b))
            return b.hex()
        assert len(b) == 24 and b == data(".data.rel.ro", va, 24)
        (pos, (kind, sym, add)), = owner.relocations(sec).items()
        assert (pos, kind) == (0, 1) and add >= 0
        obj, path = resolve(owner, sym)
        n, line, col = struct.unpack_from("<QII", b, 8)
        raw = obj.section(path)[add:add+n]
        assert raw == data(".rodata", relative[va], n)
        return f"{b.hex()} {relative[va]:#x} {raw.decode()} {line} {col}"

    (owner, cell), = [(o, s) for o in units for s in range(len(o.sh))
                      if o.section_name(s).startswith(".data._ZN6margin8BUILTINS")]
    assert owner.section(cell) == data(".data", CELL, 8200)
    (pos, (kind, sym, add)), = owner.relocations(cell).items()
    assert (pos, kind, add) == (0, 1, 0) and "9call_once" in owner.symbol(sym)
    pending = [(VA, resolve(owner, sym))]
    visited = {}
    report = []
    lengths = []
    insertions = set()
    while pending:
        va, pair = pending.pop(0)
        if va in visited:
            assert visited[va] == pair
            continue
        assert pair in functions and pair not in visited.values()
        visited[va] = pair
        o, s = pair
        b = o.section(s)
        raw = t.body(va, t.fdes[va]["end"] - va)
        diffs = u.differences(o.frame(s, 0), t.frame(va))
        assert o.frame(s, 0)["range"] == len(b)
        relas = sorted(o.relocations(s).items())
        report.append(f"FDE {va:#x}..{va+len(raw):#x} node {len(raw)} {sha(raw)} "
                      f"rust {len(b)} {sha(b)} unwind {diffs}")
        if va == large and not reuse:
            assert (len(b), len(raw)) == (688, 394) and "range" in diffs
            continue
        if va == VA:
            assert (len(b), len(raw)) == (1483, 1450) and "range" in diffs
            iterator(decode(b), False)
            iterator(decode(raw), True)
            assert len(relas) == len(EDGES)
        elif va == large:
            assert (len(b), len(raw)) == (393, 394) and diffs == ["range", "lsda"]
            bulk_calls(b, raw)
            assert [k for k, _ in relas] == [23, 78, 190, 255, 300, 321, 339, 381, 389]
            report.append("unmatched direct call at +338 versus indirect, no credit")
        else:
            mask = [(k, 4) for k, _ in relas]
            assert u.same_code(b, mask, raw)
            if reuse and va == 0x3cc5bd0:
                assert diffs == ["cfa"]
                assert o.frame(s, 0)["cfa"] == t.frame(va)["cfa"] + bytes(4)
            else:
                assert not diffs
            assert len({j for k, _ in mask for j in range(k, k+4)}) == 4*len(mask)
            assert not u.same_code(b, mask, bytes([raw[0]^1]) + raw[1:])
            assert not u.same_code(b, mask, raw[:-1])
            hits = [a for a in by_size[len(b)] if u.same_code(b, mask, t.body(a, len(b)))]
            assert va in hits
            counts = (len(b), sum(x == y for x, y in zip(b, raw)), len(mask), len(b)-4*len(mask))
            lengths.append(counts)
            report.append(f"length raw fields outside {counts} candidates {len(hits)}")
            if va == 0x3db1bd0:
                wrong = bytearray(raw)
                struct.pack_into("<i", wrong, 279, 0x2444fa0 - (va+279+4))
                assert u.same_code(b, mask, wrong)
                assert dest(wrong, 279, va) != dest(raw, 279, va) == 0x39077c0
                try:
                    placement(va, 279, wrong)
                except AssertionError:
                    pass
                else:
                    raise AssertionError("iterator twin accepted")
            if va == 0x39077c0:
                assert 0x2444fa0 in hits
                report.append("redirect +279 to 0x2444fa0 passes masked bytes and fails placement")
        for index, (k, (kind, i, add)) in enumerate(relas):
            name = o.symbol(i)
            assert 0 < k <= len(b)-4 and b[k:k+4] == bytes(4)
            j = k + (va == large and k >= 339)
            if va == VA:
                j, expected, label, ty = EDGES[index]
                assert kind == ty and label in name and dest(raw, j) == expected
            address = placement(va, j, raw)
            assert add == (12 if va == VA and k == 60 else -4)
            detail = ""
            if va == large and k == 339:
                assert kind == 4 and "14driftsort_main" in name
                assert address == 0x64e93b0 and relative[address] == 0x36fb630
                assert 0x36fb630 in t.fdes
                detail = "node GOT -> 0x36fb630"
            elif kind == 4:
                assert raw[j-1] == b[k-1] == 0xe8
                if address == 0x63f0a50:
                    assert name == "_Unwind_Resume"
                else:
                    assert address in (direct if va == VA else nested | extra | {large})
                    if address == 0x4370370:
                        insertions.add(name)
                    pending.append((address, resolve(o, i)))
            elif kind == 9:
                if address in imports:
                    assert name == imports[address]
                else:
                    final, suffix = got[address]
                    assert name.endswith(suffix) or (address == 0x64e9120 and suffix in name)
                    detail = hex(final)
            else:
                assert kind == 2
                detail = constant(o, i, address-add-4)
            report.append(f"  {k} {kind} {add} {j} {raw[j:j+4].hex()} {address:#x} "
                          f"{name.split('.llvm.')[0]} {detail}".rstrip())
    assert visited.keys() == direct | nested | extra | {VA, large}
    assert len(insertions) == (2 if reuse else 1)
    if reuse:
        assert tuple(map(sum, zip(*lengths))) == (10683, 10145, 136, 10139)
        report.append("two insertion-sort symbols resolve to the same section and FDE")
    else:
        assert tuple(map(sum, zip(*lengths))) == (8011, 7612, 101, 7607)
    report.append(f"total {len(lengths)} length raw fields outside {tuple(map(sum, zip(*lengths)))}")
    return report


root = Path(sys.argv[1])
for mode in ("trim", "reuse"):
    rows = compare(root/mode/"a", mode == "reuse")
    assert rows == compare(root/mode/"b", mode == "reuse")
    print(mode, *rows, sep="\n")
