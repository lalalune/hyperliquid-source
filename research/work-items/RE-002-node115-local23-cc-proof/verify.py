"""Offline RE-002 #3929. Run from the repository root."""
import io
import json
import struct
from hashlib import sha256
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_IMM
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Assertions required")

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
COMP, BLOCK, FALL, RUST = 0x630e460, 0x6317e10, 0x63152c0, 0x161dcf0
prior = Path(__file__).parent.parent / "RE-002-node115-bzip2-sort-error-link"


def digest(data):
    return sha256(data).hexdigest()


def checked(path, expected):
    data = path.read_bytes()
    assert digest(data) == expected, path
    print(path.name, expected)
    return data


def source(path, *tokens):
    data = path.read_bytes()
    print(path.as_posix(), digest(data))
    for token in tokens:
        assert token in data.decode(), token


vendor = Path("src/node115-db/vendor")
cc = vendor / "cc-1.13.0"
bz = vendor / "bzip2-sys-0.1.13+1.0.8"
for component, version in (("consensus", "1.12.0"), ("db", "1.13.0"), ("risk-spot-keyed-refresh", "1.14.0")):
    source(Path(f"src/node115-{component}/vendor/cc-{version}/Cargo.toml"),
           'name = "cc"', f'version = "{version}"')
source(cc / "src/lib.rs", 'self.definitions\n            .push((var.into(), val.into().map(Into::into)))',
       'for (key, value) in self.definitions.iter()', 'cmd.args.push(format!("-D{key}").into())')
source(bz / "Cargo.toml", '[build-dependencies.cc]\nversion = "1.0"')
source(bz / "build.rs", 'cc::Build::new()', '.define("BZ_NO_STDIO", None)',
       '.file("bzip2-1.0.8/blocksort.c")', '.compile("libbz2.a")')
source(bz / "bzip2-1.0.8/bzlib_private.h", '#ifndef BZ_NO_STDIO',
       'if (!(cond)) bz_internal_error ( errcode )')
source(bz / "bzip2-1.0.8/blocksort.c", 's->origPtr != -1, 1003',
       'sp < FALLBACK_QSORT_STACK_SIZE - 1, 1004', 'j < 256, 1005')
source(bz / "bzip2-1.0.8/compress.c", "BZ2_blockSort ( s );")
source(bz / "lib.rs", 'extern "C" fn bz_internal_error(errcode: c_int)')
binary = checked(Path("artifacts/node/115/hl-node"), TARGET)
records = json.loads(checked(prior / "linked-comparison.json",
    "b6c9c51ee0b879bcf930727a9525d22b4f9cbe151f9640c01be763c7b9c78181"))
linked = checked(prior / "linked-code.bin",
    "46beb089d8bcb52d22b2c1ae71da15a645d12c001aef19054422d5a2e5513fd9")
assert records["target_sha256"] == TARGET
c_link = checked(prior.parent / "RE-002-node115-bzip2-c-link/linked-code.bin",
    "2fea8200168576f7b5216df24e6e107b16204d6d9ae80548dddab4d7aa1bb93b")
elf = ELFFile(io.BytesIO(binary))
dwarf = elf.get_dwarf_info()
eh = dwarf.eh_frame_sec
hdr = elf.get_section_by_name(".eh_frame_hdr")
h = hdr.data()
base = hdr["sh_addr"]
assert h[:4] == bytes.fromhex("011b033b")
ptr, count = struct.unpack_from("<iI", h, 4)
assert base + 4 + ptr == eh.address and len(h) == 12 + count * 8
index = {base + a: base + b for a, b in struct.iter_unpack("<ii", h[12:])
         if base + a in (COMP, BLOCK, FALL, RUST)}
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def frame(start, data):
    cfi = CallFrameInfo(io.BytesIO(data), len(data), eh.address, dwarf.structs, for_eh_frame=True)
    f = cfi._parse_entry_at(index[start] - eh.address)
    assert f.header.initial_location == start and f.cie.header.return_address_register == 16
    return f


def load(start):
    f = frame(start, eh.stream.getvalue())
    n = f.header.address_range
    off, = elf.address_offsets(start, n)
    code = binary[off:off+n]
    if start == COMP:
        other = c_link[7904:7904+n]
        assert digest(code) == digest(other) == "8976327f6388e6585ff605a86f88eca5e0a04fd6c56f65f3700af2d28eff27d8"
    else:
        r, = [r for r in records["records"] if r["start"] == start]
        other = linked[r["offset"]:r["offset"]+n]
        assert r["end"] == start+n and digest(code) == digest(other) == r["sha256"]
    assert code == other
    print(f"{start:#x} size={n} sha256={digest(code)} FDE={index[start]:#x}",
          eh.stream.getvalue()[f.offset:f.offset+4+f.header.length].hex())
    ins = {i.address: i for i in md.disasm(code, start)}
    assert sum(i.size for i in ins.values()) == n
    return ins, f.get_decoded().table


def check_row(rows, pc, depth):
    row = next(r for r in reversed(rows) if r["pc"] <= pc)
    cfa = row["cfa"]
    assert cfa.reg == 7 and row[16].type == "OFFSET" and row[16].arg == -8
    if cfa.offset != depth:
        raise ValueError(f"{pc:#x} decoded={cfa.offset} expected={depth}")
    return row


def walk(start, ins, rows):
    # Depth includes the return slot. Follow both sides of direct branches.
    todo = [(start, 8, ())]
    seen = {}
    while todo:
        pc, depth, saved = todo.pop()
        if pc in seen:
            assert seen[pc] == (depth, saved)
            continue
        seen[pc] = depth, saved
        row = check_row(rows, pc, depth)
        for reg, slot in saved:
            assert row[reg].type == "OFFSET" and row[reg].arg == -slot
        i = ins[pc]
        op = i.mnemonic
        nxt = pc + i.size
        if op in ("push", "pop"):
            reg = {"rbx": 3, "rbp": 6, "r12": 12, "r13": 13, "r14": 14, "r15": 15}[i.op_str]
            if op == "push":
                depth += 8
                saved += ((reg, depth),)
            else:
                assert saved[-1] == (reg, depth)
                saved = saved[:-1]
                depth -= 8
        elif op == "ret":
            assert depth == 8 and not saved
            continue
        elif op == "call":
            assert depth % 16 == 0
            if nxt not in ins:
                assert pc in (0x630e4cf, 0x161dd21, 0x6317f2c, 0x6315ecc)
                continue
        elif op.startswith("j"):
            assert i.operands[0].type == CS_OP_IMM
            dst = i.operands[0].imm
            if dst == RUST:
                assert op == "jmp" and depth == 8 and not saved
            elif start == COMP and pc == 0x630e498:
                assert dst == 0x630ed22
            else:
                todo.append((dst, depth, saved))
            if op == "jmp":
                continue
        elif any(i.reg_name(x) in ("rsp", "esp", "sp", "spl") for x in i.regs_access()[1]):
            assert op in ("add", "sub") and i.operands[1].type == CS_OP_IMM
            depth += i.operands[1].imm * (1 if op == "sub" else -1)
        todo.append((nxt, depth, saved))
    print(f"{start:#x} checked PCs={len(seen)}/{len(ins)}")
    return seen


frames = {}
for start in (COMP, BLOCK, FALL, RUST):
    ins, rows = load(start)
    if start == COMP:
        # Only the straight-line prefix and taken/fall-through choices to blockSort.
        ins = {pc: i for pc, i in ins.items() if pc <= 0x630e4cf}
    frames[start] = ins, rows
states = {a: walk(a, *frames[a]) for a in frames}


def edge(owner, pc, dst, op, depth):
    ins, rows = frames[owner]
    i = ins[pc]
    assert i.mnemonic == op and i.operands[0].imm == dst
    assert states[owner][pc][0] == depth
    end = pc + i.size
    check_row(rows, end-1, depth)
    print(f"{pc:#x} {i.bytes.hex()} {op} {dst:#x} CFA=rsp+{depth}")
    return end


outer = edge(COMP, 0x630e4cf, BLOCK, "call", 592)
inner = edge(BLOCK, 0x6317efe, FALL, "call", 64)
direct = edge(FALL, 0x63158ef, RUST, "call", 3040)
assert frames[FALL][0][direct-10].bytes == struct.pack("<BI", 0xbf, 1004)
assert states[RUST][0x161dd21][0] == 32
for owner, pc, code, full in [(BLOCK, 0x6317f27, 1003, 64), (FALL, 0x6315ead, 1005, 3040)]:
    end = edge(owner, pc, RUST, "jmp", 8)
    ins, rows = frames[owner]
    check_row(rows, end, full)
    assert states[owner][end][0] == full
    mov = next(i for i in ins.values() if i.bytes == struct.pack("<BI", 0xbf, code))
    assert all(i.mnemonic == "pop" for a, i in ins.items() if mov.address < a < pc)
    raw = b"".join(i.bytes for a, i in ins.items() if mov.address <= a <= pc)
    print(f"{code} teardown from EDI write={raw.hex()} next={end:#x} CFA=rsp+{full}")

    # Keep code and the header index intact. Alter just the last def_cfa_offset operand.
    damaged = bytearray(eh.stream.getvalue())
    f = frame(owner, damaged)
    pos = damaged.index(bytes.fromhex("0e08450b"), f.offset, f.offset+4+f.header.length) + 1
    damaged[pos] = 16
    try:
        walk(owner, ins, frame(owner, damaged).get_decoded().table)
    except ValueError as err:
        assert str(err) == f"{pc:#x} decoded=16 expected=8"
        print(f"reject FDE byte {eh.address+pos:#x} 08->10 {err}")
    else:
        raise AssertionError("corrupt CFI accepted")

# Relative to callback RSP immediately before its indirect panic call.
for code, chain in [(1003, [outer]), (1004, [direct, inner, outer]), (1005, [inner, outer])]:
    slot = states[RUST][0x161dd21][0] - 8
    for ret in chain:
        caller = {direct: FALL, inner: BLOCK, outer: COMP}[ret]
        depth = states[caller][ret-5][0]
        check_row(frames[caller][1], ret-1, depth)
        print(f"{code} [rsp+{slot}]={ret:#x}")
        slot += depth
    print(f"{code} compressor incoming return slot=rsp+{slot}")
