"""Offline #115 inspector check. Run from repository root without -O."""
import re
import struct
import subprocess
import sys
import tarfile
from hashlib import sha256
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
here = Path(__file__).resolve().parent
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
target = Path("artifacts/node/115/hl-node")
assert sha256(target.read_bytes()).hexdigest() == digest
print("RE-002 #3929 node115", digest, "capstone", capstone.__version__)
print("python3", here.relative_to(Path.cwd()) / "verify.py", *sys.argv[1:])
coords = {("handler", 190): (30, "unreachable!"), ("handler", 206): (17, 'panic!("FrameInput::Call'),
          ("handler", 212): (17, 'panic!("FrameInput::Create'), ("handler", 296): (51, "unwrap().clone()"),
          ("traits", 121): (56, "[logs_i..]")}
if len(sys.argv) == 2:
    archive = Path(sys.argv[1])
    checksum = "2e470b2a5e177918944d8cd26174455b61b8fbfbbe7fe411d28b4097e410d11e"
    assert sha256(archive.read_bytes()).hexdigest() == checksum
    with tarfile.open(archive) as tf:
        def read(name):
            return tf.extractfile("revm-inspector-41.0.0/" + name).read()
        assert read("LICENSE") == (here / "LICENSE").read_bytes()
        assert b"6effb301cd836dcaf4848b7ebdb71093c6067bef" in read(".cargo_vcs_info.json")
        lines = read("src/handler.rs").splitlines(True)
        assert b"".join(lines[275:298]) == (here / "inspect_log.rs").read_bytes()
        for (file, line), (col, token) in coords.items():
            row = read("src/" + file + ".rs").decode().splitlines()[line-1]
            assert row[col-1:].startswith(token)
            print(file, line, col, row.strip())
    print("archive verified", checksum)

stream = target.open("rb")
elf = ELFFile(stream)
text = elf.get_section_by_name(".text")
code = text.data()
base = text["sh_addr"]
data = elf.get_section_by_name(".data.rel.ro")
ro = elf.get_section_by_name(".rodata")
frames = elf.get_section_by_name(".eh_frame")
for sec in (data, ro, frames):
    sec.contents = sec.data()


def at(sec, va, n):
    j = va - sec["sh_addr"]
    assert 0 <= j <= len(sec.contents) - n
    return sec.contents[j:j+n]


rel = {}
symbols = elf.get_section_by_name(".dynsym")
for va, info, value in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
    if info == 8:
        rel[va] = value
    elif info & 0xffffffff == 6:
        rel[va] = symbols.get_symbol(info >> 32).name
locations = {}
for file in ("handler", "traits"):
    path = f"/home/ubuntu/hl/code_Mainnet/z_vendor/revm-inspector/src/{file}.rs".encode()
    assert ro.contents.count(path) == 1
    ptr = ro["sh_addr"] + ro.contents.index(path)
    for va, dest in rel.items():
        if dest == ptr:
            length, line, col = struct.unpack("<QII", at(data, va+8, 16))
            assert length == len(path) and coords[file, line][0] == col
            locations[va] = (file, line, col)
assert len(locations) == 10 and {(f, l) for f, l, c in locations.values()} == coords.keys()

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
bodies = {}
with open("work/index/node-115-fde.tsv") as rows:
    next(rows)
    for row in rows:
        start, end, size, section, fde, cie, *_ = row.split()
        s, e = int(start, 16), int(end, 16)
        if s not in (0x22d8eb0, 0x22d9070, 0x22d94a0, 0x2962aa0, 0x29837a0,
                     0x5c842e0, 0x4326360, 0x4328f00, 0x433e7a0, 0x5adf700):
            continue
        p = int(fde, 16)
        length, back, delta, count = struct.unpack("<IIiI", at(frames, p, 16))
        assert length >= 12 and p+4-back == int(cie, 16) and p+8+delta == s
        assert section == ".text" and count == e-s == int(size)
        body = list(md.disasm(code[s-base:e-base], s))
        assert body[-1].address + body[-1].size == e
        bodies[s] = body
        print("FDE", fde, start, end, count)


def rip(i):
    for op in i.operands:
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            return i.address + i.size + i.disp


refs = {}
for s, body in bodies.items():
    for i in body:
        if i.mnemonic == "lea" and rip(i) in locations:
            refs[i.address] = rip(i)
            print("Location", hex(i.address), hex(rip(i)), *locations[rip(i)])
assert len(refs) == 12 and set(refs.values()) == locations.keys()
# Independent candidate scan for ordinary REX.W RIP-relative LEAs.
hits = set()
for m in re.finditer(rb"[\x48-\x4f]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", code):
    j = m.start()
    if base+j+7+struct.unpack_from("<i", code, j+3)[0] in locations:
        hits.add(base+j)
assert hits == refs.keys()
ins = {i.address: i for body in bodies.values() for i in body}
for va in (0x2964e90, 0x29838ab, 0x29856fe):
    assert ins[va].mnemonic == "call" and ins[va].operands[0].imm == 0x22d94a0
    print("frame_end edge", hex(va), "-> 0x22d94a0")
for va, kind in [(0x22d94dc, "Create"), (0x22d95e5, "Call")]:
    msg = f"FrameInput::{kind} expected ".encode()
    assert at(ro, rip(ins[va-7]), len(msg)+1) == bytes([len(msg)]) + msg
    assert rel[rip(ins[va+10])] == 0x1680e80
assert rel[rip(ins[0x5c842ed])] == "clock_gettime"
for i in bodies[0x22d94a0]:
    if i.mnemonic in ("cmp", "jno", "jne", "call", "mov", "je") and (
            i.mnemonic != "mov" or "+ 0x20]" in i.op_str):
        print(hex(i.address), i.mnemonic, i.op_str)
assert any(i.mnemonic == "call" and i.op_str == "0x5c842e0" for i in bodies[0x22d94a0])
print("0x5c842ed ->", rel[rip(ins[0x5c842ed])])


def guard(raw, pc, reg, block):
    add, cmp, branch = list(md.disasm(raw, pc))
    assert (add.mnemonic, cmp.mnemonic, branch.mnemonic) == ("add", "cmp", "jb")
    assert add.reg_name(add.operands[0].reg) == cmp.reg_name(cmp.operands[0].reg) == reg
    assert branch.operands[0].imm == block
    selected = [x for x in range(256) if ((x + add.operands[1].imm) & 255) < cmp.operands[1].imm]
    assert selected == list(range(0xa0, 0xa5)), "wrong opcode set"
    return selected


for pc, reg, block, call, fn in [(0x22d9110, "bl", 0x22d92a1, 0x22d92ac, 0x5adf700),
                                  (0x4340b17, "r15b", 0x4340b45, 0x4340b4b, 0x4328f00)]:
    fetch, dispatch, opcode = ((0x22d90dc, 0x22d9106, "ebx") if reg == "bl"
                               else (0x4340ae7, 0x4340b11, "r15d"))
    assert ins[fetch].mnemonic == "movzx" and ins[fetch].op_str == opcode + ", byte ptr [rax]"
    assert ins[dispatch].mnemonic == "call" and ins[dispatch].op_str == "rax"
    assert ins[dispatch+2].mnemonic == "test" and ins[dispatch+4].mnemonic == "jne"
    assert dispatch+4+ins[dispatch+4].size == pc
    print("fetch", hex(fetch), opcode, "step", hex(dispatch))
    cmp = ins[pc+ins[pc].size]
    branch = ins[cmp.address+cmp.size]
    raw = bytearray(code[pc-base:branch.address+branch.size-base])
    ops = guard(raw, pc, reg, block)
    assert ins[call].mnemonic == "call" and rel[rip(ins[call])] == fn
    assert all(ins[a].mnemonic in ("mov", "lea") for a in ins if block <= a < call)
    print("LOG", hex(pc), ops, hex(block), hex(call), hex(rip(ins[call])), "->", hex(fn))
    raw[cmp.address-pc+cmp.imm_offset] ^= 1
    try:
        guard(raw, pc, reg, block)
    except AssertionError as exc:
        assert str(exc) == "wrong opcode set"
        print("rejected modified cmp 5 -> 4", hex(cmp.address))
    else:
        raise AssertionError("accepted corrupt opcode bound")
    prefix = bodies[fn][7:14]
    for i in prefix:
        print(hex(i.address), i.mnemonic, i.op_str)
    assert [i.mnemonic for i in prefix] == ["movzx", "dec", "cmp", "jb", "mov", "test", "je"]
    assert prefix[0].op_str == "eax, byte ptr [rdi + 0x110]"
    assert prefix[1].op_str == "al" and prefix[2].op_str == "al, 0x37"
    assert prefix[3].operands[0].imm == fn+0x144 and ins[fn+0x144].mnemonic == "add"
    assert prefix[4].op_str == "rax, qword ptr [rsi + 0x280]" and prefix[5].op_str == "rax, rax"
    assert prefix[6].operands[0].imm == fn+0x16f
    assert ins[fn+0x155].mnemonic == "ret"
    for i in bodies[fn]:
        if i.group(capstone.CS_GRP_JUMP):
            assert fn <= i.operands[0].imm < fn+428 and i.operands[0].imm in ins
        if i.mnemonic == "call" and i.op_str.startswith("qword ptr [rax"):
            print("dynamic", hex(i.address), i.op_str)
    assert locations[refs[fn+0x16f]] == ("handler", 296, 51)
    assert rel[rip(ins[fn+0x176])] == 0x1680c10

# Compare two target instances. Require identical resolved edges before
# discounting any displacement, including the two separate Location records.
left, right = bodies[0x4328f00], bodies[0x5adf700]
different = fields = 0
for a, b in zip(left, right, strict=True):
    assert a.address-0x4328f00 == b.address-0x5adf700 and a.size == b.size
    if a.bytes == b.bytes:
        continue
    different += sum(x != y for x, y in zip(a.bytes, b.bytes))
    if rip(a) is not None:
        assert a.disp_size == b.disp_size == 4
        offset = a.disp_offset
        if a.mnemonic == "lea":
            dest = locations[rip(a)]
            assert dest == locations[rip(b)]
        else:
            assert a.mnemonic == "call" and rip(a) == rip(b)
            dest = rel[rip(a)]
    else:
        assert a.mnemonic == "call" and a.imm_size == b.imm_size == 4
        offset = a.imm_offset
        dest = a.operands[0].imm
        assert dest == b.operands[0].imm
    assert offset+4 == a.size and a.bytes[:offset] == b.bytes[:offset]
    fields += 1
    print("disp32", hex(a.address), hex(b.address), a.bytes.hex(), b.bytes.hex(),
          hex(dest) if isinstance(dest, int) else dest)
assert fields == 9
print("target pair raw equal", 428-different, "/428 resolved fields", fields)
out = "work/inspector-replay"
cmd = ["rustc", "+1.95.0", "--edition", "2021", "-O", str(here.relative_to(Path.cwd())/"replay.rs"), "-o", out]
print(" ".join(cmd), "&&", out, flush=True)
subprocess.run(cmd, check=True)
subprocess.run([out], check=True)
