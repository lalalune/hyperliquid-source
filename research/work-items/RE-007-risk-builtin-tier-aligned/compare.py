"""Static #115 margin initializer. Preserve the differences in the registry metrics."""
# SPDX-License-Identifier: MIT
from pathlib import Path
import json
import struct
import sys

sys.path.insert(0, "research/work-items/RE-007-risk-builtin-tier-init")
from verify import CELL, EDGES, END, VA, ELFFile, decode, dest, induction, iterator, landing, sha, u
from byte_progress import compare

HERE = Path(__file__).resolve().parent
if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# Exact decoded forms delimit the only permutations accepted. EAX/EDI writes
# also define their full 64-bit parents. XOR is the sole flag writer.
GROUPS = {
    (0x21f, 0x224): ("mov rax, r13", "xor edi, edi"),
    (0x233, 0x23b): ("mov eax, 0", "mov rdi, r13"),
    (0x3e4, 0x3ec): ("mov eax, 0", "mov rdi, r13"),
}


def effects(ins, lo, hi, expected):
    assert lo in ins and hi in ins
    items = [i for pc, i in ins.items() if lo <= pc < hi]
    assert tuple(i.mnemonic+" "+i.op_str for i in items) == expected
    reads, writes = set(), set()
    for i in items:
        def parents(regs):
            alias = {"eax": "rax", "edi": "rdi", "r15b": "r15"}
            return {alias.get(i.reg_name(r), i.reg_name(r)) for r in regs}

        rs, ws = map(parents, i.regs_access())
        assert not ws & (reads | writes) and not rs & writes
        reads.update(rs)
        writes.update(ws)
    return sorted(reads), sorted(writes)


def schedules(raw, code, frame, relocs):
    x, y = decode(raw), decode(code)
    covered = set()
    data = []
    for (lo, hi), ops in GROUPS.items():
        a = effects(x, lo, hi, ops)
        assert effects(y, lo, hi, ops[::-1]) == a
        for ins in (x, y):
            assert not any(lo < i.operands[0].imm < hi for i in ins.values()
                           if i.mnemonic.startswith("j"))
        assert not any(lo < pad < hi for _, _, pad, _ in frame["sites"])
        covered.update(range(lo, hi))
        data.append(dict(start=lo, end=hi, node=raw[lo:hi].hex(), rust=code[lo:hi].hex(),
                         node_ops=ops, rust_ops=ops[::-1], reads=a[0], writes=a[1]))
    mask = {k for r in relocs for k in range(r["offset"], r["offset"]+4)}
    assert not mask & covered
    assert all(a == b or j in mask or j in covered for j, (a, b) in enumerate(zip(raw, code, strict=True)))
    return data


def build(folder, t, raw):
    units = [u.Object(p.read_bytes()) for p in sorted(folder.glob("init.margin.*.rcgu.o"))]
    definitions = {}
    for obj in units:
        for names, s, off, size in obj.functions():
            if off == 0 and size == len(obj.section(s)):
                for name in names:
                    definitions.setdefault(name, []).append((obj, s))
    (owner, cell), = [(o, s) for o in units for s in range(len(o.sh))
                      if o.section_name(s).startswith(".data._ZN6margin8BUILTINS")]
    at = t._offset(".data", CELL)
    assert owner.section(cell) == t.data[at:at+8200]
    (pos, (kind, idx, add)), = owner.relocations(cell).items()
    assert (pos, kind, add) == (0, 1, 0)
    entry = owner.symbol(idx)
    assert "9call_once" in entry
    (o, s), = definitions[entry]
    code = o.section(s)
    frame = o.frame(s, 0)
    assert frame["range"] == len(code) == len(raw) == 1450
    assert not u.differences(frame, t.frame(VA))
    routes = landing(decode(code), frame, True)
    assert routes == landing(decode(raw), t.frame(VA), True)
    assert induction(decode(code), True) == induction(decode(raw), True)
    iterator(decode(code), True)
    iterator(decode(raw), True)
    relocs, helpers = [], {}
    for (k, (ty, sym, add)), (j, address, label, want) in zip(
            sorted(o.relocations(s).items()), EDGES, strict=True):
        name = o.symbol(sym)
        assert k == j and ty == want and label in name
        assert dest(raw, k) == address and add == (12 if k == 60 else -4)
        assert code[k:k+4] == bytes(4)
        relocs.append(dict(offset=k, kind=ty, addend=add, width=4, symbol=name.split(".llvm.")[0],
                           operand=raw[k:k+4].hex(), destination=hex(address)))
        if ty != 4 or label == "_Unwind_Resume":
            continue
        assert code[k-1] == raw[k-1] == 0xe8
        (obj, sec), = definitions[name]
        b = obj.section(sec)
        end = t.fdes[address]["end"]
        target = t.body(address, end-address)
        fields = [dict(offset=off, kind=kind, width=4, addend=delta)
                  for off, (kind, _, delta) in sorted(obj.relocations(sec).items())]
        stats = compare(b, target, fields)
        assert stats["relocation_qualified"] and not u.differences(obj.frame(sec, 0), t.frame(address))
        helpers[hex(address)] = dict(end=hex(end), source=sha(b), target=sha(target),
                                     fields=fields, comparison=stats)
    assert len(helpers) == 5
    assert o.relocations(s)[60][1] == o.relocations(s)[67][1]
    _, _, ro, offset, _ = o.syms[o.relocations(s)[60][1]]
    at = t._offset(".rodata", 0x458820)
    assert o.section(ro)[offset:offset+32] == struct.pack("<4Q", 0, 8, 0, 0) == t.data[at:at+32]
    return code, frame, routes, relocs, helpers


def main(root):
    t = u.load_target()
    assert t.fdes[VA]["end"] == END
    raw = t.body(VA, END-VA)
    slots = {CELL: VA, 0x64df4a0: 0x635de30, 0x64df830: 0x1680c10,
             0x64df4c0: 0x1680cab, 0x646ebc0: 0x43a956}
    with open(u.TARGET, "rb") as f:
        elf = ELFFile(f)
        memcpy = False
        for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
            address = r["r_offset"]
            if address in slots:
                assert r["r_info_type"] == 8 and r["r_addend"] == slots.pop(address)
            if address == 0x64df508:
                assert elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "memcpy"
                memcpy = True
        assert not slots and memcpy
    a = build(root/"a", t, raw)
    assert a == build(root/"b", t, raw)
    code, frame, routes, fields, helpers = a
    stats = compare(code, raw, fields)
    groups = schedules(raw, code, frame, fields)
    assert (stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"],
            stats["non_relocation_bytes"]) == (1379, 1375, 1394)
    assert not stats["raw_equal"] and not stats["relocation_qualified"]
    print("node #115", u.SHA256, hex(VA), hex(END))
    print("whole-symbol comparison", stats)
    print("protected calls", routes)
    for group in groups:
        print("instruction order", group)
    for loc in [*sorted(lo for lo, _ in GROUPS), 0x116, 0x224, 0x522]:
        bad = bytearray(code)
        bad[loc] ^= 1
        try:
            schedules(raw, bytes(bad), frame, fields)
        except AssertionError:
            print("rejected bit flip", hex(loc))
        else:
            raise AssertionError(hex(loc))
    for key, val in (("node", raw), ("rust", code)):
        print(key, len(val), sha(val))
        for i in decode(val).values():
            print(f"{i.address:03x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    rec = dict(start=VA, end=END, target_sha256=u.SHA256, target_body_sha256=sha(raw),
               source_body_sha256=sha(code), relocations=fields, comparison=stats,
               node_frame=t.frame(VA), object_frame=frame, protected_calls=routes,
               groups=groups, helpers=helpers)
    return code, (json.dumps(rec, indent=2, default=bytes.hex, sort_keys=True)+"\n").encode()


if __name__ == "__main__":
    for name, content in zip(("initializer.bin", "records.json"), main(Path(sys.argv[1])), strict=True):
        if "--write" in sys.argv:
            (HERE/name).write_bytes(content)
        assert (HERE/name).read_bytes() == content
