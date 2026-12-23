"""Offline #115 reader error metadata and Result visitor relocation proof."""
import csv
import hashlib
import json
import platform
import struct
import subprocess
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

root = Path("research/work-items")
wave = root / "RE-010-i3912-direct-action-decoders-wave2"
old = root / "RE-007-margin-mode-identifier-115"
sha = lambda b: hashlib.sha256(b).hexdigest()
binary = Path("artifacts/node/115/hl-node")
digest = sha(binary.read_bytes())
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, platform.python_version(), capstone.__version__, elftools.__version__)
elf = ELFFile(binary.open("rb"))
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True


def read(a, n):
    elf.stream.seek(next(elf.address_offsets(a, n)))
    b = elf.stream.read(n)
    assert len(b) == n
    return b


def rows(path):
    with path.open() as f:
        yield from csv.DictReader(f, delimiter="\t")


fde = {int(r["start_va"], 16): (int(r["fde_va"], 16), int(r["size"]))
       for r in rows(Path("work/index/node-115-fde.tsv"))}
relative = {a: v for a, k, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
            if k == 8}


def body(a, n=None):
    pos, size = fde[a]
    delta, extent = struct.unpack("<iI", read(pos + 8, 8))
    assert pos + 8 + delta == a and extent == size and n in (None, size)
    b = read(a, size)
    ins = list(cs.disasm(b, a))
    assert sum(i.size for i in ins) == size
    starts = {i.address for i in ins}
    for i in ins:
        if i.mnemonic.startswith("j") and i.operands[0].type == capstone.CS_OP_IMM:
            assert i.operands[0].imm in starts
    return b, ins


def rip(i):
    m = i.operands[1].mem
    assert i.mnemonic == "lea" and m.base == capstone.x86.X86_REG_RIP
    return i.address + i.size + m.disp


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def formatter(v, literal):
    assert read(v, 24) == struct.pack("<QQQ", 0, 0, 1)
    a = relative[v + 24]
    b, code = body(a, 25)
    assert [i.mnemonic for i in code] == ["mov", "mov", "mov", "lea", "mov", "jmp"]
    assert code[-1].op_str == "rax" and code[-2].op_str.startswith("edx,")
    p = rip(code[3])
    assert read(p, code[-2].operands[1].imm) == literal
    print(f"vtable={v:x} RELATIVE+24={a:x} {b.hex()} literal={p:x}", literal)


def check_dispatch(data, base, default, starts):
    entries = [base + x for x in struct.unpack("<15i", data)]
    assert set(entries) <= starts
    assert [j for j, a in enumerate(entries, 1) if a != default] == [1, 4, 12, 13, 14, 15]


def control(label, fn, *args):
    try:
        fn(*args)
    except AssertionError:
        print("rejected", label)
        return
    raise AssertionError(label)


expected = [0x6429d28, 0x6470fb8, 0x64af090]
names = [0x643e188, 0x6475de0, 0x64b7d28]
readers = {}
for row in rows(old / "functions.tsv"):
    a, family = int(row["entry"], 16), int(row["family"]) - 1
    b, code = body(a, int(row["fde_bytes"]))
    assert sha(b) == row["sha256"]
    j = next(k for k, i in enumerate(code) if i.mnemonic == "ja")
    assert [i.op_str for i in code[j-3:j]] == ["eax, byte ptr [rsi]", "eax", "eax, 0xe"]
    assert [i.mnemonic for i in code[j-3:j]] == ["movzx", "dec", "cmp"]
    default = code[j].operands[0].imm
    table = rip(code[j+1])
    assert [i.mnemonic for i in code[j+1:j+5]] == ["lea", "movsxd", "add", "jmp"]
    assert [i.op_str for i in code[j+2:j+5]] == ["rax, dword ptr [rcx + rax*4]", "rax, rcx", "rax"]
    data = read(table, 60)
    starts = {i.address for i in code}
    check_dispatch(data, table, default, starts)
    print(f"reader={a:x}+{len(b)} switch={table:x} default={default:x}")
    if not readers:
        for i in code[j-3:j+5]:
            show(i)
        control("tag 2 redirected to tag 1", check_dispatch,
                data[:4] + data[:4] + data[8:], table, default, starts)
    k = next(k for k, i in enumerate(code) if i.address == default)
    tagged = row["form"] == "tagged"
    arg = code[k]
    call = code[k + (4 if tagged else 3)]
    assert arg.op_str.startswith("rcx," if tagged else "rdx,")
    assert call.mnemonic == "call" and call.operands[0].imm in fde
    for i in code[k:code.index(call)+1]:
        show(i)
    v = rip(arg)
    assert v == expected[family]
    formatter(v, b"variant identifier")
    pool = names[family]
    refs = [i for i in code if i.mnemonic == "lea" and "rip" in i.op_str and rip(i) == pool]
    assert refs
    show(refs[0])
    for offset, name in enumerate([b"normal", b"noCross", b"strictIsolated"]):
        cell = pool + 16 * offset
        assert read(relative[cell], int.from_bytes(read(cell+8, 8), "little")) == name
    readers[family, tagged] = (a, code, call.operands[0].imm)
assert len(readers) == 5
control("variant names as Expected", formatter, names[0], b"variant identifier")

# Use an archived Rust object excerpt. No target field is an input to placement.
record = json.loads((wave / "records.json").read_text())
assert record["target_sha256"] == digest
src = record["sources"][16]
assert "MarginMode" in src["symbol"] and "visit_enum" in src["symbol"]
raw = (wave / "bodies.bin").read_bytes()[src["offset"]:src["offset"]+326]
assert sha(raw) == src["body_sha256"] == "3af3114677459a23e3cf97b9a533d440bbb4b2e1fc62c1e5553b2b80da201888"
print("source16", raw.hex())
refs = src["refers"]
assert [r[0] for r in refs] == ["symbol", "table", "symbol", "symbol", "symbol", "data", "symbol"]
assert "variant_seed" in refs[0][1] and "invalid_type" in refs[-1][1]
assert refs[2] == refs[3] == refs[4] and "drop_in_place" in refs[2][1]
ro = elf.get_section_by_name(".rodata")
data = ro.data()
base = ro["sh_addr"]


def switch(a, arms):
    # Each signed cell is relative to the table base, including the first.
    candidates = []
    for j, (delta,) in enumerate(struct.iter_unpack("<i", data[:len(data)//4*4])):
        p = base + 4*j
        if p + delta == a + arms[0]:
            if [p+x-a for x in struct.unpack_from("<4i", data, 4*j)] == arms:
                candidates.append(p)
    assert len(candidates) == 1
    return candidates[0]


def compare(a, target, destinations, report=True):
    fields = set()
    assert len(src["relocations"]) == len(destinations) == 7
    for rel, (kind, _), dest in zip(src["relocations"], refs, destinations):
        off = rel["offset"]
        assert rel["kind"] == (4 if kind == "symbol" else 2)
        assert raw[off:off+4] == bytes(4) and rel["addend"] == -4
        predicted = struct.pack("<i", dest + rel["addend"] - (a+off))
        assert target[off:off+4] == predicted
        fields.update(range(off, off+4))
        if report:
            print(f"+{off:x} type={rel['kind']} A=-4 S={dest:x} predicted={predicted.hex()}")
    diff = {i for i in range(326) if raw[i] != target[i]}
    assert diff == fields and len(fields) == 28
    if report:
        print(f"{a:x} raw=298/326 placed=326/326 sha256={sha(target)}")


for family, (a, peer) in enumerate([(0x2865570, 0x28651b0), (0x3bcd570, 0x3bcd6c0)]):
    for va, idx in [(a, 16), (peer, 15)]:
        r, = [r for r in record["records"] if r["start"] == va]
        assert r["source"] == idx and "MarginMode" in r["symbol"]
    _, sibling = body(peer, 495)
    calls = [i for i in sibling if i.mnemonic == "call"]
    assert calls[0].operands[0].imm == readers[family, True][0]
    drop, = {i.operands[0].imm for i in calls[1:4]}
    assert len(calls) == 7 and all(i.operands[0].imm == readers[family, True][2] for i in calls[4:])
    vtables = [i for i in sibling if i.mnemonic == "lea" and "rip" in i.op_str and rip(i) + 24 in relative]
    unit, = {rip(i) for i in vtables}
    assert len(vtables) == 3
    show(vtables[0])
    formatter(unit, b"unit")
    # Select the Result reader by its shared Content drop target among the
    # authenticated MarginMode readers, independently of this visitor's call.
    candidates = [(entry, ins, err) for (_, tagged), (entry, ins, err) in readers.items()
                  if not tagged and any(i.mnemonic == "call" and
                                        i.operands[0].type == capstone.CS_OP_IMM and
                                        i.operands[0].imm == drop for i in ins)]
    (reader, code, invalid), = candidates
    assert reader == readers[family, False][0]
    drops = [i for i in code if i.mnemonic == "call" and i.operands[0].type == capstone.CS_OP_IMM
             and i.operands[0].imm == drop]
    assert len(drops) == 4
    show(drops[0])
    for helper, size in [(drop, 445), (invalid, 100)]:
        print(f"helper={helper:x}+{size}", sha(body(helper, size)[0]))
    table = switch(a, refs[1][1])
    dests = [reader, table, drop, drop, drop, unit, invalid]
    target, visit = body(a, 326)
    assert {a+x for x in refs[1][1]} <= {i.address for i in visit}
    compare(a, target, dests)
    for i in visit:
        if i.mnemonic == "call" or (i.mnemonic == "lea" and "rip" in i.op_str):
            show(i)
    control("identifier vtable substituted for unit", compare, a, target,
            dests[:5] + [expected[family], invalid], False)
    control("corrupt reader displacement", compare, a,
            target[:19] + bytes([target[19] ^ 1]) + target[20:], dests, False)

print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
tests = subprocess.run(["cargo", "+1.95.0", "test", "--offline", "--locked", "-j2",
                        "--manifest-path", "src/node115-margin-mode-identifier/Cargo.toml",
                        "--target-dir", "work/r09target", "--", "--test-threads=1"],
                       check=True, stdout=subprocess.PIPE, text=True)
for line in tests.stdout.splitlines():
    if line.startswith("test "):
        print(line.split("; finished")[0])
assert "5 passed; 0 failed" in tests.stdout
