"""Static ELF span checks and offline Rust regression, from repository root."""
import csv
import hashlib
import io
import subprocess
import sys
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Run without -O")
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
target = Path("artifacts/node/115/hl-node")
assert hashlib.sha256(target.read_bytes()).hexdigest() == sha
print("RE-008 #3928 #115", sha)
print("Python", sys.version.split()[0], "capstone", cs.__version__, "pyelftools", elftools.__version__)
stream = target.open("rb")
elf = ELFFile(stream)
sec = elf.get_section_by_name(".eh_frame")
frames = CallFrameInfo(io.BytesIO(sec.data()), sec.data_size, sec["sh_addr"],
                       elf.get_dwarf_info().structs, for_eh_frame=True)
text = elf.get_section_by_name(".text")
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
ins = {}
wanted = {0x368b9d0: 0x368c5ab, 0x4352850: 0x4352bc9}
with open("work/index/node-115-fde.tsv") as index:
    for row in csv.DictReader(index, delimiter="\t"):
        a = int(row["start_va"], 16)
        if a not in wanted:
            continue
        b = wanted[a]
        va = int(row["fde_va"], 16)
        fde = frames._parse_entry_at(va - sec["sh_addr"])
        assert fde["initial_location"] == a and fde["address_range"] == b - a
        assert int(row["end_va"], 16) == b
        off = a - text["sh_addr"]
        assert 0 <= off < off + b - a <= text.data_size
        stream.seek(text["sh_offset"] + off)
        data = stream.read(b - a)
        body = {i.address: i for i in decoder.disasm(data, a)}
        assert sum(i.size for i in body.values()) == b - a
        edges = [int(i.op_str, 16) for i in body.values()
                 if i.mnemonic.startswith("j") and i.op_str.startswith("0x")]
        assert all(dst in body for dst in edges)
        print(f"FDE {va:x} [{a:x},{b:x}) instructions={len(body)} direct_jumps={len(edges)}",
              hashlib.sha256(data).hexdigest())
        ins.update(body)

for a, i in ins.items():
    if (0x368bf61 <= a < 0x368bfc8 or 0x368c012 <= a <= 0x368c029 or
            0x4352990 <= a < 0x43529f2 or a in (0x368bf36, 0x435295b, 0x4352909, 0x4352943,
                                               0x4352ab6, 0x4352abe, 0x4352ac4, 0x4352b4e)):
        print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
for a, op, dst in [(0x368bf36, "jne", 0x368bf61), (0x435295b, "jne", 0x4352990),
                   (0x368c01e, "call", 0x4352850), (0x4352ab6, "call", 0x4552770),
                   (0x4352b4e, "call", 0x35bd570)]:
    assert (ins[a].mnemonic, ins[a].op_str) == (op, hex(dst))

# Symbolic register roles for the nonempty span blocks. Check the data flow
# before applying the unsigned predicates to the same grid as the Rust test.
def spans(pc, head, cap, n, tmp, rest, wrap, change=None):
    def take():
        nonlocal pc
        i = change if change is not None and change.address == pc else ins[pc]
        pc += i.size
        return i.mnemonic, i.op_str

    assert take() == ("cmp", f"{head}, {cap}")
    assert take() == ("mov", f"{'esi' if tmp == 'rsi' else 'edi'}, 0")
    cond, operands = take()
    assert operands == f"{tmp}, {cap}" and cond in ("cmovae", "cmovb")
    for op, dst, src in [("sub", head, tmp), ("mov", "rdi", cap), ("sub", "rdi", head),
                         ("mov", rest, n), ("sub", rest, "rdi")]:
        assert take() == (op, f"{dst}, {src}")
    assert take() == ("ja", hex(wrap))
    assert take() == ("add", f"{n}, {head}")
    assert take() == ("mov", f"{cap}, {n}")
    total = 0
    for c in range(1, 9):
        for h in range(2*c):
            for length in range(1, c+1):
                start = h - (c if (h >= c if cond == "cmovae" else h < c) else 0)
                if not 0 <= start < c:
                    raise ValueError((c, h, length, start))
                tail = length - (c - start)
                end, second = (c, tail) if tail > 0 else (start + length, 0)
                slots = list(range(start, end)) + list(range(second))
                assert slots == [(h+i) % c for i in range(length)]
                total += 1
    return total

for addr, args in [(0x368bf7b, (0x368bf73, "rdx", "rax", "rcx", "rsi", "rsi", 0x368bf9e)),
                   (0x43529a5, (0x435299d, "rsi", "r14", "rcx", "rdi", "r9", 0x43529ca))]:
    print(hex(addr), "nonempty spans", spans(*args))
    damaged = bytearray(ins[addr].bytes)
    damaged[2] = 0x42  # CMOVB instead of CMOVAE
    mutant = next(decoder.disasm(damaged, addr))
    try:
        spans(*args, change=mutant)
    except ValueError as exc:
        print(hex(addr), damaged.hex(), "rejected noncanonical start", exc)
    else:
        raise AssertionError("mutant survived")

src = Path("src/node115-staking-projection")
for path in [src/"src/profiles/vote/store/count.rs", src/"tests/pending_heads.rs"]:
    print(path, hashlib.sha256(path.read_bytes()).hexdigest())
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
cmd = ["cargo", "+1.95.0", "test", "-j2", "--locked", "--offline", "--manifest-path", str(src/"Cargo.toml")]
print(*cmd)
for line in subprocess.check_output(cmd, text=True).splitlines():
    if line.startswith("test result:"):
        print(line.split("; finished")[0])
    elif line.startswith("test pending_ring_spans "):
        print(line)
