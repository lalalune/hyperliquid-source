"""Static #115 reply lifetime proof. Run from repository root."""
import csv
import hashlib
import json
import struct
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

sha = lambda data: hashlib.sha256(data).hexdigest()
target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
assert sha(data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(data))
with target.open("rb") as stream:
    elf = ELFFile(stream)
    assert elf["e_machine"] == "EM_X86_64"
    sections = {s.name: (s["sh_addr"], s["sh_offset"], s["sh_size"])
                for s in elf.iter_sections()}

def read(va, length, section=".text"):
    base, off, size = sections[section]
    assert 0 <= va - base <= size - length
    return data[off + va - base:off + va - base + length]

poll, outer, reply, tree = 0x2ae0100, 0x2a94660, 0x2ab86b0, 0x2470e10
wanted = {poll, outer, reply, tree, 0x2b69d20, 0x26ff210, 0x2e466b0, 0x2dd2980}
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
bodies, ins, tables = {}, {}, {}

def decode(start, buf):
    block = {i.address: i for i in decoder.disasm(buf, start)}
    assert sum(i.size for i in block.values()) == len(buf)
    for i in block.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM:
            dest = i.operands[0].imm
            if start <= dest < start + len(buf):
                assert dest in block
    return block

with open("work/index/node-115-fde.tsv") as f:
    for row in csv.DictReader(f, delimiter="\t"):
        a = int(row["start_va"], 16)
        if a not in wanted:
            continue
        va = int(row["fde_va"], 16)
        record = read(va, 21, ".eh_frame")
        cie, delta, size = struct.unpack_from("<IiI", record, 4)
        assert va + 4 - cie == int(row["cie_va"], 16)
        assert va + 8 + delta == a and a + size == int(row["end_va"], 16)
        if record[16] == 4:
            tables[a] = va + 17 + struct.unpack_from("<i", record, 17)[0]
            assert tables[a] == int(row["lsda_va"], 16)
        bodies[a] = read(a, size)
        ins.update(decode(a, bodies[a]))
        print(f"fde {va:x} {a:x}+{size} lsda={tables.get(a,0):x}")
assert bodies.keys() == wanted

def check(pc, text, code=ins):
    i = code[pc]
    assert i.mnemonic + " " + i.op_str == text, (hex(pc), i.mnemonic, i.op_str)

def rows(buf):
    # Omitted LPStart, indirect pcrel sdata4 type table, ULEB call sites.
    assert buf[:2] == b"\xff\x9b"
    pos = 2
    def uleb():
        nonlocal pos
        n = 0
        for shift in range(0, 64, 7):
            byte = buf[pos]
            pos += 1
            n |= (byte & 127) << shift
            if byte < 128:
                return n
        raise ValueError("oversized ULEB")
    uleb()
    assert buf[pos] == 1
    pos += 1
    end = uleb() + pos
    entries = []
    while pos < end:
        start, length, pad, action = (uleb() for _ in range(4))
        assert not pad or poll + pad in ins
        entries.append((poll + start, poll + start + length, poll + pad, action))
    assert pos == end
    return entries

def cleanup(buf):
    hits = [r for r in rows(buf) if r[2] == 0x2ae085e]
    assert hits == [(0x2ae06b1, 0x2ae06ee, 0x2ae085e, 0)]
    lo, hi, pad, _ = hits[0]
    calls = [(pc, i.operands[0].imm) for pc, i in ins.items()
             if lo <= pc < hi and i.mnemonic == "call"]
    assert calls == [(0x2ae06b6, 0x5c842e0), (0x2ae06e9, 0x5c84210)]
    assert ins[0x2ae06e9].size + 0x2ae06e9 == hi
    return calls

table = read(tables[poll], 156, ".gcc_except_table")
print("cleanup", [(hex(pc), hex(dest)) for pc, dest in cleanup(table)],
      "range=2ae06b1..2ae06ee pad=2ae085e action=0")
for pc, text in {
    0x2dd29ea:"call 0x24d6e80", 0x2dd2b69:"call 0x23a3800",
    0x2dd2b6e:"movabs rax, 0x8000000000000000",
    0x2e467ea:"call 0x2dd2980", 0x2e46815:"mov qword ptr [rbx], 4",
    0x26ff308:"call 0x2e466b0", 0x2b6aa53:"call 0x26ff210",
    0x2b6abea:"mov r15b, 0x44", 0x2b6aba9:"mov byte ptr [rcx], r15b",
    0x2ae0114:"mov r12, rdi", 0x2ae0449:"lea rdi, [rsp + 0x1d0]",
    0x2ae0454:"call 0x2b69d20", 0x2ae0461:"cmp bpl, 0x46",
    0x2ae0465:"jne 0x2ae0483", 0x2ae04de:"call 0x2aa3f90",
    0x2ae04e3:"cmp bpl, 0x45", 0x2ae04e7:"jne 0x2ae0643",
    0x2ae085e:"mov r12, rax", 0x2ae0861:"lea rdi, [rsp + 0x128]",
    0x2ae0869:"call 0x2a94660", 0x2ae086e:"jmp 0x2ae08aa",
    0x2ae08f4:"call 0x63f0a50",
}.items():
    check(pc, text)

# Byte provenance from the completed exchange. Track both exits, including
# partial stores. Calls preserve nonvolatile registers and unrelated locals.
def transfer(code):
    mem = {0x1d0 + k: k for k in range(72)}
    regs = {}
    pointers = {"rsp": 0, "r12": 0x10000}
    def address(op):
        assert not op.mem.index
        return pointers[i.reg_name(op.mem.base)] + op.mem.disp
    def load(op):
        if op.type == X86_OP_REG:
            return regs[i.reg_name(op.reg)][:op.size]
        assert op.type == X86_OP_MEM
        return [mem.get(address(op) + k) for k in range(op.size)]
    for start, end in [(0x2ae0459, 0x2ae0461), (0x2ae0483, 0x2ae04db),
                       (0x2ae0643, 0x2ae06a3), (0x2ae06ee, 0x2ae079f)]:
        regs = {key: val for key, val in regs.items() if key in ("bpl", "r15")}
        pc = start
        while pc < end:
            i = code[pc]
            pc += i.size
            dst, src = i.operands
            if i.mnemonic == "lea":
                pointers[i.reg_name(dst.reg)] = address(src)
                continue
            assert i.mnemonic in ("mov", "movzx", "movaps", "movups")
            if dst.type == X86_OP_MEM and i.reg_name(dst.mem.base) == "rbx":
                assert src.type == X86_OP_IMM
                continue
            values = load(src)
            if dst.type == X86_OP_REG:
                key = i.reg_name(dst.reg)
                regs["bpl" if key == "ebp" else key] = values
            else:
                assert len(values) == dst.size
                for k, v in enumerate(values):
                    mem[address(dst) + k] = v
        assert pc == end
    for base in (0x128, 0x10000):
        assert [mem.get(base + k) for k in range(72)] == list(range(72)), hex(base)

transfer(ins)
print("ready 44: rsp+1d0 -> unwind rsp+128 and return r12, 72/72 positions each")

def dispatch(code):
    for pc, text in {
        outer:"cmp byte ptr [rdi], 0x44", outer+3:"jne 0x2aaf620",
        outer+9:"add rdi, 8", outer+13:"jmp 0x2ab86b0",
        0x2ab86b5:"mov rcx, qword ptr [rdi]", 0x2ab86b8:"sub rcx, 3",
        0x2ab86bc:"mov eax, 2", 0x2ab86c1:"cmovae rax, rcx",
        0x2ab86c5:"test rax, rax", 0x2ab86c8:"je 0x2ab86ea",
        0x2ab86ca:"cmp rax, 1", 0x2ab86ce:"jne 0x2ab872c",
        0x2ab86d0:"mov rax, qword ptr [rdi + 8]", 0x2ab86d4:"mov rcx, rax",
        0x2ab86d7:"neg rcx", 0x2ab86da:"jno 0x2ab8711",
        0x2ab86dc:"add rdi, 0x10", 0x2ab86e5:"jmp 0x2470e10",
        0x2ab8711:"jae 0x2ab872c", 0x2ab8713:"mov rdi, qword ptr [rdi + 0x10]",
        0x2ab8717:"shl rax, 3", 0x2ab871b:"lea rsi, [rax + rax*2]",
        0x2ab871f:"xor edx, edx", 0x2ab8731:"ret ",
        0x2470e1b:"mov rbx, qword ptr [rdi]", 0x2470e27:"mov r13, qword ptr [rdi + 8]",
        0x2470e2b:"mov r14, qword ptr [rdi + 0x10]", 0x2470e3a:"mov r15d, 0xe8",
        0x24710bd:"mov r15d, 0xe8", 0x24710da:"mov esi, 0x148",
        0x24710df:"cmovb rsi, r15", 0x24710e5:"call r12",
    }.items():
        check(pc, text, code)
    for pc in (0x2ab8726, 0x2470e40, 0x24710c3):
        i = code[pc]
        assert i.address + i.size + i.disp == 0x64df4a0
    assert code[0x2ab8726].mnemonic == "jmp"
    assert code[0x24710c3].op_str.startswith("r12, ")
    assert code[0x2470e40].op_str.startswith("r12, ")

dispatch(ins)
base, off, size = sections[".rela.dyn"]
slot = data.find(struct.pack("<Q", 0x64df4a0), off, off + size)
assert slot >= off and (slot - off) % 24 == 0
assert struct.unpack_from("<QQq", data, slot) == (0x64df4a0, 8, 0x635de30)
print("44/4 rsp+138 capacity: 0 return, >0 ptr=[rsp+140] size=24*cap, MIN tree=&rsp+140")
print(f"RELA {base+slot-off:x} RELATIVE 64df4a0 -> 635de30")

def compare(name, start, expected):
    windows = json.loads(Path(f"research/byte-windows/{name}.json").read_text())["windows"]
    row, = [r for r in windows if r["start"] == start]
    ref = row["source"]
    source = Path(ref["path"]).read_bytes()[ref["offset"]:][:ref["length"]]
    target_body = bodies[start]
    assert sha(source) == ref["body_sha256"] and sha(target_body) == row["target_body_sha256"]
    assert len(source) == len(target_body)
    meta = row["relocations"]
    fields = json.loads(Path(meta["path"]).read_text())
    for key in meta["pointer"]:
        fields = fields[key]
    diff = {k for k, pair in enumerate(zip(source, target_body)) if pair[0] != pair[1]}
    mask = set()
    print(row["id"], "source", source.hex())
    for field in fields:
        k = field["offset"]
        assert field["width"] == 4
        mask.update(range(k, k+4))
        dest = start + k + 4 + struct.unpack_from("<i", target_body, k)[0]
        assert expected[k] == dest
        op, = [i for pc, i in ins.items() if start <= pc < start+k and pc+i.size == start+k+4]
        assert (op.disp_offset if field["kind"] == 9 else op.imm_offset) == start+k-op.address
        print(f" +{k:x} kind={field['kind']} A={field['addend']} {source[k:k+4].hex()} vs {target_body[k:k+4].hex()} -> {dest:x}")
    assert diff == mask and len(mask) == 4 * len(expected)
    print(f"raw={len(source)-len(diff)}/{len(source)} outside differences={len(diff-mask)}")

compare("exact-copies-differing-callees", outer, {5:0x2aaf620, 14:reply})
compare("harness-rematch-05", reply, {54:tree, 75:0x2325ab0, 120:0x64df4a0,
                                      153:0x64df4a0, 161:0x63f0a50})
for pc in (0x2ae0454, 0x2ae0693, 0x2ae069b, 0x2ae06b6, 0x2ae06e9,
           0x2ae0861, 0x2ae0869, outer+13, 0x2ab86e5, 0x2ab8726):
    i = ins[pc]
    print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")

def reject(name, fn, arg):
    try:
        fn(arg)
    except AssertionError:
        print("rejected", name)
    else:
        raise AssertionError("accepted " + name)

# Alter only scratch record copies after authentication. Each remains decodable.
bad = bytearray(table)
pos = bad.index(bytes.fromhex("b10b3dde0e00"))
print(f"LSDA {tables[poll]+pos:x}", bad[pos:pos+6].hex())
bad[pos+3] ^= 7  # 0x75e -> 0x759, another real pad
reject("redirect to 2ae0859", cleanup, bad)
for a, pc, name, test in [(poll, 0x2ae066b, "shift saved collection", transfer),
                          (outer, outer+9, "shift inner pointer", dispatch)]:
    buf = bytearray(bodies[a])
    i = ins[pc]
    buf[pc-a+(i.disp_offset or i.imm_offset)] ^= 8
    reject(name, test, ins | decode(a, buf))
