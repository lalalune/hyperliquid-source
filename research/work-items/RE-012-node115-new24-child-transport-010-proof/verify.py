"""RE-012 #3911. Static ELF and independent Rust section comparison. MIT."""
from collections import defaultdict
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from struct import iter_unpack, unpack_from

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_AC_WRITE
from capstone.x86 import X86_OP_MEM, X86_REG_RSP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")


def digest(data, expected):
    assert sha256(data).hexdigest() == expected
    return expected


blob = Path("artifacts/node/115/hl-node").read_bytes()
print("RE-012 #3911 node115", digest(blob,
      "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"))
elf = ELFFile(BytesIO(blob))
assert elf["e_machine"] == "EM_X86_64" and elf.little_endian
print("exit", digest(Path("src/node115-write-progress/exit/src/lib.rs").read_bytes(),
      "cd229d95a87f19cdf55473c2b8560491aae07c1a0ef8c30027c64ff8f35f1eee"))
prior = Path("research/work-items/RE-012-node115-tcp-write-polls")
record = (prior / "records.json").read_bytes()
digest(record, "9b5b7fe73c076be147b4852e21fbfdb3d696100c0c73c6cf0bf282bf9eb90993")
rust = json.loads(record)["functions"]["write-timed"]
source = bytes.fromhex((prior / "write-timed.rebuilt.hex").read_text())
print("unplaced", digest(source, rust["rebuilt_sha256"]))


def read(section, va, n):
    s = elf.get_section_by_name(section)
    off = va - s["sh_addr"]
    assert 0 <= off <= s["sh_size"] - n
    p = s["sh_offset"] + off
    return blob[p:p+n]


base = 0x2b7a290
timeout, measure, transfer, timer = 0x2a9e950, 0x2aaac50, 0x2aaa460, 0x2abc7e0
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
code = {}
cie = 0x103d604
# zPLR, indirect pcrel personality, pcrel sdata4 LSDA and PC.
c = read(".eh_frame", cie, 25)
assert c[4:18] == bytes.fromhex("00000000 01 7a504c5200 01781007") and c[18] == 155
assert c[23:] == b"\x1b\x1b"


def frame(fde, start, length):
    raw = read(".eh_frame", fde, 21)
    _, back, pc, size, aug, rel = unpack_from("<IIiIBi", raw)
    assert fde + 4 - back == cie and aug == 4
    assert (fde + 8 + pc, size) == (start, length)
    body = read(".text", start, size)
    ins = list(md.disasm(body, start))
    assert sum(i.size for i in ins) == size
    code.update((i.address, i) for i in ins)
    print(f"fde={fde:x} start={start:x} size={size} instructions={len(ins)}",
          sha256(body).hexdigest())
    return body, fde + 17 + rel


target, lsda = frame(0x1186074, base, 4755)
frame(0x11728c0, timeout, 96)
frame(0x117501c, measure, 119)
frame(0x1174d58, transfer, 141)
frame(0x117906c, timer, 136)
assert lsda == 0x26a0e0
digest(target, rust["target_body_sha256"])
assert len(target) == len(source)
diff = [i for i, (x, y) in enumerate(zip(target, source)) if x != y]
print("raw differences", len(diff), "decimal offsets", *diff)
fields = {f["offset"]: f for f in rust["fields"]}


# Compare selected sender instructions against unplaced code, excluding only
# the rel32 fields individually checked below.
checked = set()


def expect(pc, text):
    i = code[pc]
    checked.add(pc)
    assert i.mnemonic + " " + i.op_str == text, (hex(pc), i.mnemonic, i.op_str)
    return i.address + i.size


# Resolve the call operands without using the placement column in records.json.
slots = defaultdict(list)
for addr, info, dest in iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
    if addr in (0x64dfdc8, 0x64dfdb8, 0x64e1358):
        slots[addr].append((info, dest))


def edge(pc, dest, label, indirect=False):
    checked.add(pc)
    i = code[pc]
    assert i.mnemonic == "call" and i.size == (6 if indirect else 5)
    field = pc + i.size - 4 - base
    f = fields[field]
    assert label in f["symbol"] and f["addend"] == -4
    assert f["kind"] == ("gotpcrel" if indirect else "plt32")
    assert source[field:field+4] == bytes(4)
    assert source[pc-base:field] == target[pc-base:field]
    resolved = pc + i.size + unpack_from("<i", target, field)[0]
    if indirect:
        assert slots[resolved] == [(8, dest)]
    else:
        assert resolved == dest
    print(f"{pc:x} {i.bytes.hex()} +{field} {f['kind']} {label} {resolved:x} => {dest:x}")
    return resolved


edge(0x2b7b086, 0x5ce94c0, "poll_delay", True)
nz = edge(0x2b7b10b, 0x5ce8da0, "drop_slow", True)
zero = edge(0x2b7b11c, 0x5ce86d0, "drop_slow", True)
for pc in (0x2b7b129, 0x2b7b427):
    edge(pc, timer, "runtime..Timer")
edge(0x2b7b48d, timeout, "timeout..Timeout")
edge(0x2b7b4a0, measure, "lu..measure")
edge(0x2b7b4b2, transfer, "lu..transfer")

# Compute reaching stack stores over normal edges, including tag dispatch tables.
pred = defaultdict(set)
stores = defaultdict(set)
for pc, i in code.items():
    if not base <= pc < base + len(target):
        continue
    for op in i.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RSP and op.access & CS_AC_WRITE:
            for slot in (0x40, 0x50, 0x68):
                if op.mem.disp < slot + 8 and slot < op.mem.disp + op.size:
                    stores[slot].add(pc)
    if i.mnemonic not in ("jmp", "ret", "ud2"):
        pred[pc+i.size].add(pc)
    if i.mnemonic.startswith("j"):
        if i.op_str == "rax":
            lea = code[0x2b7a2b2 if pc == 0x2b7a2c8 else pc-14]
            assert lea.mnemonic == "lea" and "rip" in lea.op_str
            table = lea.address + lea.size + lea.disp
            count = 5 if table == 0x604d0c else 4
            for d in unpack_from(f"<{count}i", read(".rodata", table, 4*count)):
                assert table+d in code
                pred[table+d].add(pc)
        else:
            pred[int(i.op_str, 16)].add(pc)


def bindings(slot, value, definitions):
    for start, store, reg in definitions:
        end = expect(start, f"lea {reg}, [rbx + {value:#x}]")
        assert end == store or (end == 0x2b7ab5d and
                                expect(end, "mov edx, 0x170") == store)
        expect(store, f"mov qword ptr [rsp + {slot:#x}], {reg}")
    for origin in origins:
        todo, seen, found = [origin], set(), set()
        while todo:
            pc = todo.pop()
            if pc in seen:
                continue
            seen.add(pc)
            if pc in stores[slot]:
                found.add(pc)
            else:
                assert pred[pc], hex(pc)
                todo.extend(pred[pc])
        assert found == {s for _, s, _ in definitions}, (hex(slot), list(map(hex, found)))
    print(f"4 sites rsp+{slot:x} => rbx+{value:x} stores", *map(hex, sorted(found)))


expect(0x2b7a2a8, "mov rbx, rdi")
origins = (0x2b7b086, 0x2b7b10b, 0x2b7b11c, 0x2b7b129)
bindings(0x40, 0x168, [(0x2b7a852, 0x2b7a859, "rcx"), (0x2b7ab56, 0x2b7ab62, "rdi")])
bindings(0x50, 0x300, [(0x2b7a4c4, 0x2b7a4cb, "rax"), (0x2b7b2fc, 0x2b7b303, "rax")])
bindings(0x68, 0xe0, [(0x2b7a4d7, 0x2b7a4de, "rcx"), (0x2b7b29f, 0x2b7b2a6, "r8")])


def sequence(pc, *instructions):
    for text in instructions:
        pc = expect(pc, text)
    return pc


# Validate the timeout destructor on the poll unwind path against both
# halves of the inline write_exit decrement. Displacements are RIP-relative.
def release(first, nonzero, other, join):
    for start, slot in ((first, nz), (other, zero)):
        pc = sequence(start, "mov rax, qword ptr [rdi]", "lock dec qword ptr [rax]",
                      f"jne {join:#x}")
        i = code[pc]
        assert i.mnemonic == "call" and i.op_str.startswith("qword ptr [rip + ")
        assert pc + i.size + i.disp == slot
        if start == first:
            assert pc == nonzero
            expect(pc+i.size, f"jmp {join:#x}")
        else:
            assert pc+i.size == join


assert sequence(0x2b7b0f2, "lea rdi, [rbx + 0x170]", "cmp byte ptr [rbx + 0x168], 0",
                "je 0x2b7b113") == 0x2b7b102
release(0x2b7b102, 0x2b7b10b, 0x2b7b113, 0x2b7b122)
assert expect(0x2b7b122, "lea rdi, [rbx + 0x178]") == 0x2b7b129
prologue = ("push r14", "push rbx", "push rax")
assert sequence(timeout, *prologue, "mov rbx, rdi", "add rdi, 8",
                "cmp byte ptr [rbx], 0", "je 0x2a9e971") == 0x2a9e960
release(0x2a9e960, 0x2a9e969, 0x2a9e971, 0x2a9e980)
sequence(0x2a9e980, "add rbx, 0x10", "mov rdi, rbx", "add rsp, 8",
         "pop rbx", "pop r14", "jmp 0x2abc7e0")
print("timeout +168: +0 variant +8 counter pointer +10 timer; both release arms agree")


def table_rows(data):
    p = 2

    def uleb():
        nonlocal p
        result = 0
        for shift in range(0, 64, 7):
            b = data[p]
            p += 1
            result |= (b & 127) << shift
            if b < 128:
                return result
        raise ValueError("oversize uleb")

    assert data[:2] == b"\xff\x9b"
    uleb()  # type table offset
    assert data[p] == 1
    p += 1
    length = uleb()
    end = p + length
    while p < end:
        offset, size = uleb(), uleb()
        pos = p
        pad = uleb()
        yield offset, size, pad, uleb(), pos
    assert p == end


data = read(".gcc_except_table", lsda, 320)
rows = list(table_rows(data))
assert [[a, b, hex(c), d] for a, b, c, d, _ in rows] == rust["call_site_rows"]
print(f"LSDA {lsda:x} {len(rows)} Rust rows agree")


def landing(rows, pc):
    (row,) = [r for r in rows if base+r[0] <= pc and
              pc+code[pc].size <= base+r[0]+r[1]]
    assert row[3] == 0 and base+row[2] in code
    return base+row[2], row[4]


# Distinguish the three cleanup obligations BEFORE the shared state stores.
def prefix(pc):
    if pc == 0x2b7b455:
        sequence(pc, "mov r15, rax", "jmp 0x2b7b488")
        end = sequence(0x2b7b488, "mov rdi, qword ptr [rsp + 0x40]", "call 0x2a9e950")
        assert end == 0x2b7b492
        return "timeout"
    if pc == 0x2b7b41d:
        sequence(pc, "mov r15, rax", "lea rdi, [rbx + 0x178]", "call 0x2abc7e0",
                 "jmp 0x2b7b492")
        return "timer"
    expect(pc, "jmp 0x2b7b45a")
    sequence(0x2b7b45a, "mov r15, rax", "jmp 0x2b7b492")
    return "none"


def obligations(rows):
    return [prefix(landing(rows, pc)[0]) for pc in origins]


expected = ["timeout", "timer", "timer", "none"]
def validate(rows):
    if obligations(rows) != expected:
        raise ValueError("wrong remaining cleanup")


validate(rows)
for pc, action in zip(origins, expected):
    pad, pos = landing(rows, pc)
    print(f"{pc:x} LSDA+{pos:x} {data[pos:pos+2].hex()} => {pad:x} {action}")

# Check both enclosing drops take the immediate return, independent of
# pre-unwind contents. The two stores use little-endian byte order.
sequence(0x2b7b492, "mov word ptr [rbx + 0x2f9], 0x200",
         "mov rdi, qword ptr [rsp + 0x40]", "call 0x2aaac50",
         "mov rax, qword ptr [rsp + 0x50]", "mov byte ptr [rax], 2",
         "mov rdi, qword ptr [rsp + 0x68]", "call 0x2aaa460")
for entry, arg, gate, ret in [(measure, 0x168, 0x192, 0x2aaac99),
                              (transfer, 0xe0, 0x220, 0x2aaa4bc)]:
    sequence(entry, *prologue, f"cmp byte ptr [rdi + {gate:#x}], 3", f"jne {ret:#x}")
    sequence(ret, "add rsp, 8", "pop rbx", "pop r14", "ret ")
    assert arg+gate in (0x2fa, 0x300)
    print(f"{entry:x} +{arg:x}+{gate:x}={arg+gate:x} value 2 != 3 => {ret:x} return")

# Corrupt only a private LSDA copy. Both replacements are still valid
# instruction boundaries. Re-evaluate paths without the Rust-row/hash check.
for victim, donor in [(0, 1), (3, 0)]:
    bad = bytearray(data)
    v, d = [landing(rows, origins[k])[1] for k in (victim, donor)]
    bad[v:v+2] = data[d:d+2]
    changed = list(table_rows(bad))
    assert len(changed) == len(rows)
    actual = obligations(changed)
    assert actual[victim] == expected[donor] != expected[victim]
    try:
        validate(changed)
    except ValueError as error:
        assert str(error) == "wrong remaining cleanup"
    else:
        raise AssertionError("accepted corrupt LSDA")
    print(f"reject LSDA+{v:x} {bad[v:v+2].hex()} {expected[victim]} => {actual[victim]}")

operands = {n for off in (3576, 3709, 3726, 3738, 4504, 4606, 4625, 4643)
            for n in range(off, off+4)}
selected = {n for pc in checked if base <= pc < base+len(target)
            for n in range(pc-base, pc-base+code[pc].size)}
assert not (set(diff) & selected) - operands
print("checked sender instruction bytes", len(selected),
      "unplaced differences within them", len(selected & set(diff)))
