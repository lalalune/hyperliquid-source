"""Static dataflow over the bounded #115 path. Only rebuilt Rust runs."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from random import Random
from struct import unpack_from
from subprocess import check_output

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("checks require assertions")
packet = Path(__file__).resolve().parent
work = Path("work/assets16")
work.mkdir(parents=True, exist_ok=True)
target = Path("artifacts/node/115/hl-node")
digest = sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
caller, leaf = 0x2c70160, 0x2ccdd80
entry, stop = 0x2c70c1b, 0x2c70cc6
with target.open("rb") as f:
    elf = ELFFile(f)
    text = elf.get_section_by_name(".text")
    frame = elf.get_section_by_name(".eh_frame")
    code, unwind = text.data(), frame.data()


def body(start, end, fde, cie, encoding, records=unwind):
    p = fde - frame["sh_addr"]
    size, back, delta, extent = unpack_from("<IIiI", records, p)
    assert size >= 12 and fde + 4 - back == cie
    c = cie - frame["sh_addr"]
    assert records[c+4:c+8] == bytes(4) and records[c+8:c+8+len(encoding)] == encoding
    if encoding.startswith(b"\x01zPLR"):
        # Skip the four-byte personality reference, check LSDA and FDE formats.
        assert records[c+22:c+24] == b"\x05\x1b"
    assert fde + 8 + delta == start
    if start + extent != end:
        raise ValueError("wrong FDE range")
    i = start - text["sh_addr"]
    assert 0 <= i <= len(code) - extent
    raw = code[i:i+extent]
    print("FDE", hex(fde), hex(start), hex(end), extent, sha256(raw).hexdigest())
    return raw


def decode(raw, start):
    items = {i.address: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in items.values()) == len(raw)
    return items


outer = body(caller, 0x2c70fd9, 0x118deec, 0x103d604, b"\x01zPLR\0\x01x\x10\x07\x9b")
inner = body(leaf, 0x2ccddb1, 0xd8b2b8, 0xca6ed8, b"\x01zR\0\x01x\x10\x01\x1b")
damaged = bytearray(unwind)
damaged[0x118deec - frame["sh_addr"] + 12] ^= 1
try:
    body(caller, 0x2c70fd9, 0x118deec, 0x103d604, b"\x01zPLR\0\x01x\x10\x07\x9b", damaged)
except ValueError as error:
    assert str(error) == "wrong FDE range"
    print("CONTROL corrupted caller FDE extent rejected")
else:
    raise AssertionError("corrupt range accepted")
full = decode(outer, caller)
assert entry in full and stop in full
sites = [a for a, i in full.items() if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM
         and i.operands[0].imm == leaf]
assert sites == [0x2c70e23, 0x2c70e87, 0x2c70eca]
path = {a: i for a, i in full.items() if entry <= a < stop or 0x2c70d85 <= a < 0x2c70f02}
path.update(decode(inner, leaf))
for a, i in path.items():
    print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def le(x, n):
    return x.to_bytes(n, "little")


# Model only operations in this slice. Caller frame and output are disjoint.
def project(ins, row):
    first, inc, second, da, db, dc = row
    if not (0 <= first < 2**256 and 0 <= second < 2**256 and 0 <= dc < 2**256
            and all(0 <= v < 2**64 for v in (inc, da, db))):
        raise ValueError("row field out of range")
    reg = dict(rsp=0, rbp=4096, r13=inc, r12=db)
    mem = {}

    def store(addr, value, width):
        mem.update(enumerate(le(value, width), addr))

    def load(addr, width):
        return int.from_bytes(bytes(mem[addr+j] for j in range(width)), "little")

    for j in range(4):
        store(0x140-8*j, (first >> (64*j)) & mask, 8)
        store(0x120-8*j, (second >> (64*j)) & mask, 8)
    store(0x100, da, 8)
    store(0x170, dc, 32)
    # Unrelated copied fields and inactive payload. No definedness claim.
    for off, width in [(0x200, 24), (0x220, 24), (0x260, 32)]:
        store(off, (1 << (8*width))-1, width)
    pc, ret, failed = entry, None, None
    seen = []
    while pc != stop:
        assert len(seen) < 180
        seen.append(pc)
        i = ins[pc]
        pc += i.size
        op, args = i.mnemonic, i.operands

        def name(r):
            return {"eax": "rax", "r9b": "r9"}.get(i.reg_name(r), i.reg_name(r))

        def addr(o):
            m = o.mem
            return reg[name(m.base)] + (reg[name(m.index)] * m.scale if m.index else 0) + m.disp

        def read(o):
            if o.type == cs.CS_OP_REG:
                return reg[name(o.reg)]
            if o.type == cs.CS_OP_IMM:
                return o.imm
            return load(addr(o), o.size)

        def write(o, x):
            if o.type == cs.CS_OP_REG:
                reg[name(o.reg)] = x
            else:
                store(addr(o), x, o.size)

        if op == "ret":
            pc, ret = ret, None
            continue
        dst = args[0]
        if op in ("mov", "movaps", "movups", "movdqu", "movdqa"):
            write(dst, read(args[1]))
        elif op == "lea":
            write(dst, addr(args[1]) & mask)
        elif op in ("add", "adc", "sub", "sbb"):
            assert dst.size == 8
            rhs = read(args[1]) + (cf if op in ("adc", "sbb") else 0)
            x = read(dst) + (rhs if op in ("add", "adc") else -rhs)
            cf = not 0 <= x <= mask
            write(dst, x & mask)
        elif op == "setb":
            write(dst, int(cf))
        elif op in ("xor", "pxor"):
            assert dst.reg == args[1].reg
            write(dst, 0)
            if op == "xor":
                cf, zf = False, True
        elif op in ("test", "cmp"):
            a, b = map(read, args)
            zf = (a & b == 0) if op == "test" else a == b
        elif op == "call":
            assert read(dst) == leaf and ret is None
            ret, pc = pc, leaf
        elif op == "jmp":
            pc = read(dst)
        elif op in ("jae", "jb", "jne", "je"):
            take = (not cf if op == "jae" else cf) if op in ("jae", "jb") else (zf == (op == "je"))
            if take == (op != "jae"):
                failed = i.address
            if take:
                pc = read(dst)
        else:
            raise ValueError(i)
    tag = load(4096, 8)
    assert tag in (0, 1)
    return (load(4104, 32) if tag else None), failed, seen


mask, maximum = 2**64-1, 2**256-1
cases = [
    (0, 0, 0, 0, 0, 0), (maximum, 1, 0, 1, 0, 0),
    (1 << 255, 0, 1 << 255, 0, 1, 0), (maximum, 0, 1, 0, 0, 1),
    (0, 0, 0, 1, 0, 0), (1, 0, 0, 1, 1, 0), (2, 0, 0, 1, 1, 1),
    (maximum, 0, 0, mask, mask, maximum-2*mask),
    (1 << 192, 0, 0, 1, 0, 0), (maximum, 0, 0, 0, 0, 0),
]
rng = Random(3908)
for _ in range(256):
    cases.append(tuple(rng.getrandbits(n) for n in (256, 64, 256, 64, 64, 256)))

rust = ["rustc", "+1.95.0"]
print(check_output(rust + ["-V"]).decode().strip())
flags = ["--edition=2021", "--target=x86_64-unknown-linux-gnu", "-O"]
lib = work / "libnode115_sub256_borrow.rlib"
obj = work / "residual.o"
check_output(rust + flags + ["--crate-type=lib", "--crate-name=node115_sub256_borrow",
                             f"--emit=obj={obj},link={lib}", "src/node115-sub256-borrow/lib.rs"])
with obj.open("rb") as f:
    elf = ELFFile(f)
    for s in elf.iter_sections():
        if s.name.startswith(".text.") and s.data_size:
            buf = s.data()
            print(s.name, len(buf), buf.hex())
            assert not any(i.mnemonic == "call" for i in decode(buf, 0).values())
            if "8subtract" in s.name:
                print("standalone subtract equal positions", sum(a == b for a, b in zip(buf, inner)),
                      "of", len(inner), "extra bytes", len(buf)-len(inner))
        if s["sh_type"] == "SHT_RELA":
            for r in s.iter_relocations():
                sym = elf.get_section(s["sh_link"]).get_symbol(r["r_info_sym"])
                print(s.name, hex(r["r_offset"]), "type", r["r_info_type"],
                      sym.name or elf.get_section(sym["st_shndx"]).name, "addend", r["r_addend"])

probe = work / "probe"
check_output(rust + flags + [packet / "probe.rs", "--extern", f"node115_sub256_borrow={lib}", "-o", probe])
payload = b"".join(le(x, n) for row in cases for x, n in zip(row, (32, 8, 32, 8, 8, 32)))
results = check_output([probe], input=payload)
assert len(results) == 33 * len(cases)
hits, visited = Counter(), set()
for index, row in enumerate(cases):
    value, branch, trace = project(path, row)
    visited.update(trace)
    total = sum(row[:3])
    residual = total - sum(row[3:])
    assert value == (residual if total <= maximum and residual >= 0 else None)
    hits[hex(branch) if branch else "valid"] += 1
    expected = bytes([value is not None]) + le(value or 0, 32)
    assert results[index*33:index*33+33] == expected, (index, row)
    if index < 10:
        print("case", index, hex(branch) if branch else "valid", "calls", trace.count(leaf),
              "value", hex(value) if value is not None else "-")
assert visited == set(path) and len(hits) == 7
print("PASS", len(cases), "instructions reached", len(visited), dict(hits),
      "Rust output sha256", sha256(results).hexdigest())
# Flip bit 255 of the last debit in the actual all-zero probe input.
bad = bytearray(payload[:120])
bad[-1] ^= 128
changed = check_output([probe], input=bad)
assert results[:33] == b"\x01" + bytes(32) and changed == bytes(33)
assert project(path, (0, 0, 0, 0, 0, 1 << 255))[:2] == (None, 0x2c70ed4)
print("CONTROL debit_c bit255: valid zero -> rejected at 0x2c70ed4")
