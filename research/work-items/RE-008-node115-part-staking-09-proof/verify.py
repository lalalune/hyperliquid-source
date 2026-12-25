"""Resolve two staking visit_seq relocation sets from disjoint caller evidence."""
import csv
import hashlib
import json
from pathlib import Path
import struct

import capstone as cs
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not __debug__:
    raise RuntimeError("checks require assertions")


def sha(data):
    return hashlib.sha256(data).hexdigest()


path = ROOT / "artifacts/node/115/hl-node"
image = path.read_bytes()
assert sha(image) == DIGEST
print("node115", DIGEST)
with path.open("rb") as stream:
    elf = ELFFile(stream)
    sections = {s.name: (s["sh_addr"], s["sh_size"], s["sh_offset"])
                for s in elf.iter_sections()}
    assert elf["e_machine"] == "EM_X86_64"


def read(section, va, size):
    base, length, offset = sections[section]
    assert base <= va and va + size <= base + length
    start = va - base + offset
    return image[start:start + size]


base, length, _ = sections[".rela.dyn"]
relative = {p: v for p, kind, v in struct.iter_unpack("<QQq", read(".rela.dyn", base, length))
            if kind == 8}
with (ROOT / "work/index/node-115-fde.tsv").open() as stream:
    index = {int(r["start_va"], 16): r for r in csv.DictReader(stream, delimiter="\t")}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def body(a):
    row = index[a]
    p = int(row["fde_va"], 16)
    size, back, delta, span = struct.unpack("<IIiI", read(".eh_frame", p, 16))
    cie = p + 4 - back
    assert size >= 12 and cie == int(row["cie_va"], 16)
    # Both CIEs use DW_EH_PE_pcrel | DW_EH_PE_sdata4.
    hdr = read(".eh_frame", cie + 8, 17)
    assert (hdr.startswith(b"\x01zR\0\x01\x78\x10\x01\x1b") or
            (hdr.startswith(b"\x01zPLR\0\x01\x78\x10\x07\x9b") and hdr[16] == 27))
    assert p + 8 + delta == a and a + span == int(row["end_va"], 16)
    return read(".text", a, span)


def decode(a):
    raw = body(a)
    ins = list(md.disasm(raw, a))
    assert ins[-1].address + ins[-1].size == a + len(raw)
    return ins


def dest(i):
    if i.operands[0].type == cs.CS_OP_IMM:
        return i.operands[0].imm
    assert "rip" in i.op_str
    return i.address + i.size + i.disp


def calls(ins):
    return [dest(i) for i in ins if i.mnemonic == "call" and
            (i.operands[0].type == cs.CS_OP_IMM or "rip" in i.op_str)]


def diagnostic(ins, text):
    visitor = (ROOT / "src/node115-alt-chain-visitors/src/main.rs").read_bytes()
    assert text.split()[1] + b' = "' + text + b'";' in visitor
    matches = []
    for i in ins:
        if i.mnemonic != "lea" or not i.op_str.startswith("rdx, [rip"):
            continue
        vt = dest(i)
        if vt + 24 not in relative:
            continue
        if read(".data.rel.ro", vt, 24) != struct.pack("<QQQ", 0, 0, 1):
            continue
        method = relative[vt + 24]
        code = decode(method)
        if len(code) != 6 or code[3].mnemonic != "lea" or "rip" not in code[3].op_str:
            continue
        literal = dest(code[3])
        if code[4].op_str == f"edx, {len(text):#x}" and read(".rodata", literal, len(text)) == text:
            matches.append((i.address, vt, method, literal))
    (match,) = matches
    print(text.decode(), "lea/table/fmt/text", *(hex(x) for x in match))


def duplicate(ins, build):
    j, = [k for k, i in enumerate(ins) if i.mnemonic == "call" and i.op_str == hex(build)]
    assert ins[j+1].mnemonic == "cmp" and ins[j+2].mnemonic == "je"
    block = next(k for k, i in enumerate(ins) if i.address == dest(ins[j+2]))
    lea, length, custom = ins[block:block+3]
    assert lea.mnemonic == "lea" and lea.op_str.startswith("rdi, [rip")
    assert length.mnemonic == "mov" and length.op_str == "esi, 0xd"
    assert custom.mnemonic == "call" and read(".rodata", dest(lea), 13) == b"duplicate key"
    return dest(lea), dest(custom)


def predict(parent, dispatch, peer, value, stake):
    outer = decode(parent)
    diagnostic(outer, b"struct CValidatorStakes")
    assert calls(outer).count(dispatch) == 2
    assert peer in calls(decode(dispatch))
    sibling = decode(peer)
    _, _, v, grow, free, build, custom, free2, resume = calls(sibling)
    assert v == value and free == free2 and stake in calls(decode(v))
    assert relative[grow] == 0x43bbc60 and relative[free] == 0x635de30
    assert sections[".plt"][0] <= resume < sum(sections[".plt"][:2])
    literal, error = duplicate(sibling, build)
    assert custom == error
    diagnostic(decode(stake), b"struct CValidatorStake")
    # Select the pair seed by a call to the same value reader in the
    # registered SeqAccess layout family. Never consult visit_seq here.
    candidates = []
    for addr, row in index.items():
        if int(row["size"]) not in (939, 982):
            continue
        if any(i.mnemonic == "call" and i.op_str == hex(stake)
               for i in md.disasm(read(".text", addr, int(row["size"])), addr)):
            candidates.append(addr)
    seed, = candidates
    ins = decode(seed)
    k, = [j for j, i in enumerate(ins) if i.mnemonic == "call" and i.op_str == hex(stake)]
    assert ins[k+1].op_str == "dword ptr [rsp + 0x10], 1" and ins[k+2].mnemonic == "je"
    assert ins[k+5].op_str == "xmm0, xmmword ptr [rsp + 0x18]"
    assert ins[k+6].op_str == "xmmword ptr [rsp + 0x80], xmm0"
    stores = [(i.operands[0].mem.disp, i.operands[0].size) for i in ins
              if i.mnemonic.startswith("mov") and i.operands[0].type == cs.CS_OP_MEM
              and i.operands[0].mem.base == cs.x86.X86_REG_RBX]
    assert [(20, 2), (16, 4), (0, 8), (8, 8), (26, 2), (22, 4), (32, 16)] == stores[-7:]
    assert any(i.op_str == "xmm0, xmmword ptr [rsp + 0x80]" for i in ins)
    print("outer/dispatch/peer/value/seed/seed-call/stake",
          *(hex(x) for x in (parent, dispatch, peer, value, seed, ins[k].address, stake)))
    return [grow, seed, free, build, literal, custom, free, resume]


predictions = [
    predict(0x1f97ac0, 0x2d7c980, 0x279f1a0, 0x1dbd450, 0x1f6ff40),
    predict(0x40d3500, 0x3c8d690, 0x3723850, 0x3f4bbe0, 0x4004180),
]

targets = (0x27fe9b0, 0x3796080)
registry = json.loads((ROOT / "research/byte-windows/fp-foundation.json").read_text())
rows = {r["start"]: r for r in registry["windows"] if r["start"] in targets}
del registry


def compare(a, expected, fields, source):
    # Compare signed field values, never write a placed instruction.
    target = body(a)
    assert len(source) == len(target) == 438
    mismatches = [j for j, (x, y) in enumerate(zip(source, target)) if x != y]
    covered = set()
    errors = []
    for field, symbol in zip(fields, expected, strict=True):
        off = field["offset"]
        assert field["addend"] == -4 and source[off:off+4] == bytes(4)
        wanted = symbol + field["addend"] - (a + off)
        actual = struct.unpack_from("<i", target, off)[0]
        if actual != wanted:
            errors.append(off)
        covered.update(range(off, off+4))
    assert len(covered) == 32 and set(mismatches) <= covered
    return errors, mismatches


for n, a in enumerate(targets):
    r = rows[a]
    ref = r["source"]
    start = ref["offset"]
    source = (ROOT / ref["path"]).read_bytes()[start:start+ref["length"]]
    assert sha(source) == ref["body_sha256"] and sha(body(a)) == r["target_body_sha256"]
    info = r["relocations"]
    record = json.loads((ROOT / info["path"]).read_text())
    for key in info["pointer"]:
        record = record[key]
    assert [f["kind"] for f in record] == [9, 4, 9, 4, 2, 4, 9, 4]
    assert [f.get("role") for f in record] == [
        "RawVec::grow_one", "SeqAccess::next_element_seed", "sdallocx",
        "build", None, "Error::custom", "sdallocx", "_Unwind_Resume"]
    assert bytes.fromhex(record[4]["bytes"]) == b"duplicate key"
    expected = predictions[n]
    errors, diff = compare(a, expected, record, source)
    assert not errors
    print(f"{a:#x} FDE={index[a]['fde_va']} size={len(source)} raw_equal={len(source)-len(diff)}",
          "diff_offsets", ",".join(map(str, diff)))
    print("registered Rust", source.hex())
    for f, symbol in zip(record, expected):
        off = f["offset"]
        print(f"+{off:#05x} type={f['kind']} A=-4 {f.get('role','literal')} {symbol:#x}",
              "observed_le", body(a)[off:off+4].hex())
    ins = decode(a)
    assert a in calls(decode((0x2d7c980, 0x3c8d690)[n]))
    assert duplicate(ins, expected[3]) == tuple(expected[4:6])
    by_pc = {i.address: i for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            assert dest(i) in by_pc
    # Follow tag 1 through spare capacity, append and back to next_element.
    assert by_pc[a+0x8f].mnemonic == "call" and dest(by_pc[a+0x8f]) == expected[1]
    assert by_pc[a+0x9e].op_str == "rax, 2" and by_pc[a+0xa2].mnemonic == "je"
    assert by_pc[a+0xb8].op_str == "eax, 1" and by_pc[a+0xbb].mnemonic == "jne"
    assert by_pc[a+0xc6].mnemonic == "jne" and dest(by_pc[a+0xc6]) == a+0x60
    assert dest(by_pc[a+0xbb]) == a+0x105 and dest(by_pc[a+0xa2]) == a+0xcf
    assert by_pc[a+0xae].op_str == "xmmword ptr [rsp + 0x70], xmm1"
    assert by_pc[a+0x72].op_str == "xmm1, xmmword ptr [rsp + 0x70]"
    assert by_pc[a+0x65].op_str == "rcx, [r12 + r12*4]"
    assert by_pc[a+0x7c].op_str == "xmmword ptr [rax + rcx*8 + 0x18], xmm1"
    assert by_pc[a+0x81].op_str == "r12" and by_pc[a+0x81].mnemonic == "inc"
    assert by_pc[a+0xcd].mnemonic == "jmp" and dest(by_pc[a+0xcd]) == a+0x60
    wrong = predictions[1-n]
    rejected, _ = compare(a, wrong, record, source)
    assert rejected == [144, 310, 369, 379]
    print("control wrong peer rejected at", rejected)
    damaged = [dict(f) for f in record]
    damaged[1]["offset"] += 1
    try:
        compare(a, expected, damaged, source)
    except AssertionError:
        print("control corrupt SeqAccess relocation offset +1 rejected")
    else:
        raise RuntimeError("corrupt input accepted")
print("PASS 2 FDEs, 876 bytes, 16 predicted fields, 0 unexplained differences")
