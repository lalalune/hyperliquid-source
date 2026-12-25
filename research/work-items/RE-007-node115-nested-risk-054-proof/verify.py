"""RE-007 #3916. Read-only #115 caller and mode-2 dataflow checks."""
import hashlib
import struct
import subprocess
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

target = Path("artifacts/node/115/hl-node")
packet = Path(__file__).resolve().parent
caller, fold, summary = 0x2c61b30, 0x3beb980, 0x448b800
ends = {caller: 0x2c622e7, fold: 0x3bebd62, summary: 0x448b967,
        0x38b54b0: 0x38b55f3, 0x3c43150: 0x3c432f4, 0x4716be0: 0x4716cb6,
        0x4524e40: 0x4524fb1, 0x2c622f0: 0x2c62585}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def read(va, length):
    stream.seek(next(elf.address_offsets(va, length)))
    return stream.read(length)


def check_frames():
    seen = set()
    with subprocess.Popen(["readelf", "-wf", target], stdout=subprocess.PIPE) as proc:
        for line in proc.stdout:
            if b" FDE " in line and b" pc=" in line:
                a, b = (int(v, 16) for v in line.split(b" pc=")[1].split(b".."))
                if a in ends:
                    require(ends[a] == b, "FDE extent")
                    seen.add(a)
        require(proc.wait() == 0 and seen == ends.keys(), "missing FDE")
    print("FDE", " ".join(f"{a:x}..{b:x}" for a, b in ends.items()))


def decode(start, peer=None):
    body = read(start, ends[start] - start)
    rows = list(md.disasm(body, start))
    require(sum(i.size for i in rows) == len(body), "decode")
    nodes = {i.address for i in rows}
    edges = [(i.address, i.operands[0].imm) for i in rows
             if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM]
    require(all(dst in nodes for _, dst in edges), "branch boundary")
    print(f"{start:x} bytes={len(body)} insns={len(rows)} direct-branches={len(edges)}",
          hashlib.sha256(body).hexdigest())
    if peer:
        path = packet.parent / ("RE-007-node115-" + peer) / "source.hex"
        src = bytes.fromhex(path.read_text())[-len(body):]
        require(len(src) == len(body), "source extent")
        diff = [j for j, (x, y) in enumerate(zip(src, body)) if x != y]
        print(peer, "raw-diff", len(diff), *diff)
        require(len(diff) == (48 if start == fold else 33), "peer delta")
    code.update({i.address: i for i in rows})


def at(addr, expected):
    i = code[addr]
    text = (i.mnemonic + " " + i.op_str).strip()
    require(text == expected, f"{addr:x} {text}")
    return i.operands[-1].imm if i.operands and i.operands[-1].type == cs.CS_OP_IMM else None


def rip(addr):
    i = code[addr]
    require(i.operands[-1].mem.base == cs.x86.X86_REG_RIP, "RIP operand")
    return addr + i.size + i.disp


def bind(addr, dest, rel):
    slot = rip(addr)
    require(code[addr].mnemonic == "call" and rel.get(slot) == dest, "helper binding")
    return f"{addr:x}->{slot:x}->{dest:x}"


def dispatch(table, rel):
    dest = base + struct.unpack_from("<i", table, mode * 4)[0]
    require(dest == 0x448b890, "mode destination")
    at(dest, "mov edx, dword ptr [r12 + 0x38]")
    return (bind(dest + 14, 0x3c43150, rel), bind(dest + 26, 0x38b54b0, rel))


def location(site, expected):
    addr = rip(site)
    length, line, col = struct.unpack("<QII", read(addr + 8, 16))
    name = read(rel[addr], length).decode()
    require((name, line, col) == expected, "report site")
    print(f"{site:x}->{addr:x}", name, line, col)


def reject(name, table, links, reason):
    try:
        dispatch(table, links)
    except ValueError as err:
        require(str(err) == reason, "unexpected control failure")
        print("rejected", name, reason)
        return
    raise ValueError("accepted " + name)


stream = target.open("rb")
digest = hashlib.file_digest(stream, "sha256").hexdigest()
require(digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "target")
print("node115", digest, "capstone", cs.__version__)
elf = ELFFile(stream)
check_frames()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
decode(caller)
decode(fold, "margin-folds")
decode(summary, "position-summary")
rel = {slot: value for slot, kind, value in
       struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
       if kind == 8 and 0x6400000 <= slot < 0x6500000}
for line in (packet / "flow.txt").read_text().splitlines():
    if line and not line.startswith("#"):
        addr, expected = line.split(" ", 1)
        at(int(addr, 16), expected)

mode = at(0x2c61bea, "mov ecx, 2")
base = rip(0x448b837)
table = read(base, 20)
print(bind(0x2c61bef, fold, rel), bind(0x3bebbaf, summary, rel))
print(f"mode={mode} table={base:x} raw={table.hex()}", *dispatch(table, rel))
require(rip(0x2c61bcc) == rip(0x2c61c2b) == 0x64fda80, "fallback")
for site in (0x2c61c0f, 0x2c621b0, 0x2c621e3, 0x2c62217, 0x2c62246, 0x2c622d1):
    print(bind(site, 0x4524e40, rel))
location(0x2c61c08, ("l1/src/qtys/mod.rs", 833, 1))
for site in (0x2c621a4, 0x2c621d7, 0x2c62208, 0x2c6223a):
    location(site, ("l1/src/qtys/impl_wei.rs", 6, 1))
require(read(rip(0x2c62278), 8) == struct.pack("<II", 0x43300000, 0x45300000)
        and read(rip(0x2c62284), 16) == struct.pack("<dd", 2.**52, 2.**84), "u64 bias")
print("conversion biases 2^52 2^84")
reject("swap-A-B", table[:8] + table[12:16] + table[8:12] + table[16:], rel, "mode destination")
reject("backstop-for-maintenance", table, rel | {rip(0x448b8aa): rel[rip(0x448b8f9)]}, "helper binding")


def reachable(start, blocked):
    """Normal intraprocedural edges, including fallthrough after calls."""
    todo = [start]
    visited = set()
    while todo:
        pc = todo.pop()
        if pc == blocked or pc in visited:
            continue
        visited.add(pc)
        i = code[pc]
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.CS_OP_IMM, "unexpected computed edge")
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret") and pc + i.size < ends[start]:
            todo.append(pc + i.size)
    return visited


for entry, gate, use in (
    (caller, 0x2c61b97, 0x2c61bef),
    (caller, 0x2c61bea, 0x2c61bef),
    (caller, 0x2c61b91, 0x2c61c79),
    (caller, 0x2c61cb9, 0x2c62159),
    (caller, 0x2c62159, 0x2c622b5),
    (fold, 0x3beba70, 0x3bebbaf),
    (fold, 0x3bebb13, 0x3bebbaf),
):
    require(use in reachable(entry, None) and use not in reachable(entry, gate), "dominance")
    print(f"{gate:x} dominates {use:x}")

for pc, i in code.items():
    if 0x2c61cbe <= pc < 0x2c62159:
        for op in i.operands:
            if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RSP:
                require(not (op.access & cs.CS_AC_WRITE and op.mem.disp < 32
                             and op.mem.disp + op.size > 24), "direct scale overwrite")

# Compare decoded carry and high-half decisions with an unbounded integer model.
limit = (1 << 64) - 1
scale = code[0x2c61c71].operands[-1].imm
boundary = limit // scale
for terms in ([], [boundary], [boundary, 1], [limit, 1, 2], [1, 2, 3]):
    total = reports = 0
    for term in terms:
        carry, low = divmod(total + term, 1 << 64)
        reports += carry
        total = limit if carry else low
    high, low = divmod(total * scale, 1 << 64)
    result = None if high else low
    ref = sum(terms) * 100
    require(result == (ref if ref <= limit else None), "checked scale")
    print("model", terms, "outer reports", reports, "scaled", result)
