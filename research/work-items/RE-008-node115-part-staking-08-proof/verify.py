"""Static #115 ValidatorL1VoteTracker caller checks. Run from repository root."""
import json
import re
import struct
from hashlib import sha256
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

root = Path("research/work-items")
decoder = root / "RE-008-alt-state-type-decoders"
wire = root / "RE-011-alt-wire-fields"
rows = {r["start"]: r for r in json.loads((decoder / "census.json").read_text())["windows"]}
selectors = json.loads((wire / "records.json").read_text())["records"]
target = Path("artifacts/node/115/hl-node")
binary = target.read_bytes()
digest = sha256(binary).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
stream = target.open("rb")
elf = ELFFile(stream)
ro = elf.get_section_by_name(".rodata")
data = ro.data()
base = ro["sh_addr"]
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
names = re.findall(rb'=> b"([^"]+)"', Path("src/node115-alt-chain-fields/src/lib.rs")
                   .read_bytes().split(b"record!(validator_l1_vote_tracker {")[1].split(b"}")[0])
assert names == [b"prune_bucket_guard", b"at2", b"active", b"hc"]
block = b"".join(names)
description = b"struct ValidatorL1VoteTracker with 4 elements"
anchors = {}
for slot, info, ptr in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
    if info == 8 and data.startswith(description, ptr - base) and ptr >= base:
        section = elf.get_section_by_name(".data.rel.ro")
        assert struct.unpack_from("<Q", section.data(), slot - section["sh_addr"] + 8)[0] == len(description)
        anchors[slot] = ptr
print("name runs", data.count(block), "description anchors", len(anchors))


def template(word):
    literal = word + b" field `"
    pattern = bytes([len(literal)]) + literal + b"\xc0\x01`\0"
    assert data.count(pattern) == 1
    return base + data.index(pattern)


duplicate, missing = map(template, (b"duplicate", b"missing"))
print("templates", hex(duplicate), hex(missing))
copies = [(0x1b8fc60, 0x1c23560), (0x30bf1b0, 0x32379c0), (0x4985220, 0x4982ab0)]
fde = {}
with open("work/index/node-115-fde.tsv") as index:
    next(index)
    for line in index:
        start, end, _, section, addr, *_ = line.split()
        if section == ".text":
            fde[int(start, 16)] = (int(end, 16), int(addr, 16))


def body(start, size):
    end, addr = fde[start]
    eh = elf.get_section_by_name(".eh_frame")
    pos = eh["sh_offset"] + addr - eh["sh_addr"]
    delta, extent = struct.unpack_from("<iI", binary, pos + 8)
    assert addr + 8 + delta == start and extent == size == end - start
    text = elf.get_section_by_name(".text")
    offset = start - text["sh_addr"] + text["sh_offset"]
    return binary[offset:offset + size]


def decode(code, start):
    ins = list(md.disasm(code, start))
    assert ins[-1].address + ins[-1].size == start + len(code)
    return ins


def ref(i):
    assert i.mnemonic == "lea" and "[rip " in i.op_str
    return i.address + i.size + i.disp


def peer_helpers(peer):
    ins = decode(body(peer, 10095), peer)
    pairs = {(ref(ins[n-4]), ins[n+3].operands[0].imm)
             for n, i in enumerate(ins) if i.mnemonic == "lea" and "[rip " in i.op_str
             and ref(i) == duplicate and ins[n+3].mnemonic == "call"}
    (pair,) = pairs
    body(pair[0], 19)
    body(pair[1], 154)
    return pair


def check_names(run):
    assert run == block, "field bytes"


def check_table(words, address, start):
    offsets = tuple(address + x - start for x in struct.unpack("<5i", words))
    # Block entries relative to the registered Rust body, in Field order.
    assert offsets == (0x4d1, 0x5e6, 0x53c, 0x598, 0x516), "arm permutation"
    return offsets


def reject(fn, reason, *args):
    try:
        fn(*args)
    except AssertionError as error:
        assert str(error) == reason
        return
    raise AssertionError("corruption accepted")


def verify(start, peer):
    fmt, report = peer_helpers(peer)
    row = rows[start]
    code = body(start, 8184)
    with (decoder / "bodies.bin").open("rb") as f:
        f.seek(row["offset"])
        rust = f.read(len(code))
    assert sha256(rust).hexdigest() == row["body_sha256"]
    assert sha256(code).hexdigest() == row["target_body_sha256"]
    fields = {r["offset"]: r for r in row["relocations"]}
    diff = {k for k, (a, b) in enumerate(zip(code, rust)) if a != b}
    assert diff <= {x + j for x in fields for j in range(4)}
    ins = decode(code, start)
    idx = {i.address - start: n for n, i in enumerate(ins)}
    proved = set()

    def bind(i, dest):
        call = i.mnemonic == "call"
        off = i.address - start + (i.imm_offset if call else i.disp_offset)
        r = fields[off]
        assert r["type"] == (4 if call else 2) and off not in proved
        assert (i.operands[0].imm if call else ref(i)) == dest
        assert struct.unpack_from("<i", code, off)[0] == dest - (start + off + 4)
        proved.add(off)

    def branch(off, mnemonic, dest):
        i = ins[idx[off]]
        assert i.mnemonic == mnemonic and i.operands[0].imm == start + dest

    (selector,) = [s for s in selectors if "validator_l1_vote_tracker" in s["method"]
                   and s["callers"][0]["start"] == start]
    sel = selector["start"]
    with (wire / "linked.bin").open("rb") as f:
        f.seek(selector["source"]["offset"])
        assert body(sel, 268) == f.read(268)
    for off in (0x93b, 0xa52):
        bind(ins[idx[off]], sel)
    def operands(off, *expected):
        actual = tuple(i.op_str for i in ins[idx[off]:idx[off]+len(expected)])
        assert actual == expected, (hex(off), actual)

    operands(0x930, "rdi, [rsp + 0x68]", "rsi, r12", "rdx, rbp")
    operands(0x940, "byte ptr [rsp + 0x68], 9")
    operands(0x947, "eax, byte ptr [rsp + 0x69]", "byte ptr [rsp + 0x41], al",
             "byte ptr [rsp + 0x40], 9")
    operands(0xa4d, "rdi, [rsp + 0x40]")
    operands(0x4ad, "ebp, byte ptr [rsp + 0x40]", "bpl, 9")
    operands(0x4bc, "eax, byte ptr [rsp + 0x41]")
    operands(0x4c8, "rax, dword ptr [rcx + rax*4]", "rax, rcx", "rax")
    branch(0x945, "jne", 0x99a)
    branch(0x955, "jmp", 0x4ad)
    branch(0xa57, "jmp", 0x4ad)
    branch(0x4b6, "jne", 0x16eb)
    assert [i.mnemonic for i in ins[idx[0x4ad]:idx[0x4d1]]] == [
        "movzx", "cmp", "jne", "movzx", "lea", "movsxd", "add", "jmp"]
    table = ref(ins[idx[171]]) + 1940
    assert fields[1220]["addend"] - fields[174]["addend"] == 1940
    bind(ins[idx[0x4c1]], table)
    words = data[table-base:table-base+20]
    arms = check_table(words, table, start)
    reject(check_table, "arm permutation", words[4:8] + words[:4] + words[8:], table, start)
    slots = [ref(i) for i in ins if i.mnemonic == "lea" and "[rip " in i.op_str and ref(i) in anchors]
    assert len(slots) == 3 and len(set(slots)) == 1
    origin = anchors[slots[0]] - len(block)
    run = data[origin-base:origin-base+len(block)]
    check_names(run)
    reject(check_names, "field bytes", run[:20] + b"3" + run[21:])

    def diagnostic(off, key, kind):
        seq = ins[idx[off]:idx[off]+18]
        call = next(j for j, i in enumerate(seq) if i.mnemonic == "call")
        leas = [i for i in seq[:call] if i.mnemonic == "lea" and "[rip " in i.op_str]
        name, writer, form = leas
        assert seq[2].mnemonic == "mov" and seq[2].operands[1].imm == len(names[key])
        bind(name, origin + sum(map(len, names[:key])))
        bind(writer, fmt)
        bind(form, kind)
        bind(seq[call], report)

    operands(arms[0], "r15, r15")
    operands(arms[1], "rax, 0x8000000000000001", "qword ptr [rsp + 0x20], rax")
    operands(arms[2], "byte ptr [rsp + 0xb0], 2")
    operands(arms[3], "qword ptr [rsp + 0x168], 1")
    operands(arms[4], "rdi, [rsp + 0x68]", "rsi, r14", "edx, 1")
    branch(0x531, "je", 0x3f9)
    for key, (delta, condition) in enumerate([(3, "jne"), (15, "jne"), (8, "jne"), (9, "je")]):
        guard = arms[key] + delta
        dest = ins[idx[guard]].operands[0].imm - start
        branch(guard, condition, dest)
        assert [i.mnemonic for i in ins[idx[dest]:idx[dest+29]]] == ["mov"] * 6
        diagnostic(dest + 29, key, duplicate)
    # Map exhaustion, required guard, optional at2, required active and hc.
    operands(0x407, "r13d")
    operands(0xf87, "r15, r15", "r13, 0x8000000000000001")
    operands(0xf9a, "qword ptr [rsp + 0x20], r13")
    operands(0xfa1, "qword ptr [rsp + 0xc0], 0", "qword ptr [rsp + 0xc8], 8",
             "xmm0, xmm0", "xmmword ptr [rsp + 0xd0], xmm0")
    operands(0xff2, "byte ptr [rsp + 0xb0], 2")
    operands(0x1063, "byte ptr [rsp + 0x168], 1")
    branch(0x40a, "je", 0xf6a)
    branch(0xf94, "je", 0xcb6)
    branch(0xf9f, "jne", 0xfcd)
    default = ins[idx[0xfa1]:idx[0xfcb]]
    assert [i.mnemonic for i in default] == ["mov", "mov", "pxor", "movdqa", "mov", "mov"]
    assert [i.operands[1].imm for i in default[:2]] == [0, 8]
    branch(0xfcb, "jmp", 0xff2)
    branch(0xffa, "jne", 0x1063)
    branch(0x1074, "jne", 0x10d5)
    for key, off in [(0, 0xcb6), (2, 0xffc), (3, 0x1076)]:
        diagnostic(off, key, missing)
    remaining = diff - {x + j for x in proved for j in range(4)}
    print(f"{start:#x} selector={sel:#x} table={table:#x} names={origin:#x} peer={peer:#x}"
          f" formatter={fmt:#x} report={report:#x} fields={len(proved)}/{len(fields)}"
          f" raw={len(diff)} explained={len(diff)-len(remaining)} remaining={len(remaining)}")
    print("operand offsets", *sorted(proved))


for pair in copies:
    verify(*pair)
print("PASS each copy rejects swapped guard entries and at2 -> at3")
