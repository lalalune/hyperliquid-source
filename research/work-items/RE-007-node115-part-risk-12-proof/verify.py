"""Offline #115 FDE, wrapper CFG and output frame comparison. Run from repo root."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
TARGET = Path("artifacts/node/115/hl-node")
PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x3cd80d0
END = 0x3cd8292
TREE = 0x35c14a0
DEC = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
DEC.detail = True


def check(ok, context):
    if not ok:
        raise ValueError(context)


def decode(code, va):
    ins = {i.address: i for i in DEC.disasm(code, va)}
    check(sum(i.size for i in ins.values()) == len(code), hex(va))
    return ins


def windows():
    with TARGET.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
        check(digest == PIN, "target")
        print("RE-007 #3916 node #115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        eh = elf.get_section_by_name(".eh_frame")
        data = eh.data()
        result = {}
        for record, expected, size in [
            (0xe556f0, START, 450), (0xdde144, TREE, 1429),
            (0x121dc84, 0x38b5300, 425), (0x121dcc0, 0x38b54b0, 323),
            (0xecfaec, 0x4550ee0, 228), (0xecfb14, 0x45510d0, 226),
        ]:
            pos = record - eh["sh_addr"]
            length, back, rel, n = struct.unpack_from("<IIiI", data, pos)
            cie = pos + 4 - back
            check(0 <= cie < pos and pos + 4 + length <= len(data), "FDE")
            # zR or zPLR, R = DW_EH_PE_pcrel | sdata4.
            prefix = data[cie+8:cie+25]
            check(prefix.startswith(b"\x01zR\0\x01\x78\x10\x01\x1b") or
                  (prefix.startswith(b"\x01zPLR\0\x01\x78\x10\x07") and prefix[16] == 27), "CIE")
            va = record + 8 + rel
            check((va, n) == (expected, size), "FDE range")
            off = va - text["sh_addr"]
            check(0 <= off <= text["sh_size"] - n, ".text")
            f.seek(text["sh_offset"] + off)
            code = f.read(n)
            result.update(decode(code, va))
            print(f"FDE {record:#x} [{va:#x},{va+n:#x}) {n}")
            if va == START:
                wrapper = code
        return result, wrapper


def stores(ins, register, offset=0):
    words = {}
    for i in ins:
        if i.mnemonic != "mov":
            continue
        dst, src = i.operands
        if dst.type == cs.CS_OP_MEM and i.reg_name(dst.mem.base) == register:
            check(dst.size == 8 and not dst.mem.index and dst.mem.disp % 8 == 0, i.address)
            words[offset + dst.mem.disp // 8] = src.imm if src.type == cs.CS_OP_IMM else i.reg_name(src.reg)
    return words


def paths(ins):
    # Structural paths only. No condition feasibility or target execution.
    for pc, expected in {
        0x3cd810a: "jb 0x3cd8134",  # both excluded
        0x3cd812e: "ja 0x3cd81dc",  # other finite pairs
        0x3cd813a: "neg rcx",
        0x3cd813d: "jno 0x3cd8177",
        0x3cd8146: "je 0x3cd818b",
        0x3cd8148: "lea rdi, [rbx + 8]",
        0x3cd81ff: "sub rax, r15",
        0x3cd8202: "jne 0x3cd820e",
        0x3cd8204: "xor r15d, r15d",
        0x3cd8207: "xor r13d, r13d",
        0x3cd820a: "xor ecx, ecx",
        0x3cd8217: "cmovae rcx, r13",
        0x3cd822a: "ja 0x3cd8234",
    }.items():
        i = ins[pc]
        check(f"{i.mnemonic} {i.op_str}" == expected, f"guard {pc:#x}")
    pending = [(START, [])]
    exits, seen = set(), set()
    while pending:
        pc, path = pending.pop()
        check(pc not in path and START <= pc < END, "wrapper edge")
        seen.add(pc)
        path = path + [pc]
        i = ins[pc]
        if i.mnemonic == "ret":
            writes = stores((ins[a] for a in path), "rbx")
            calls = tuple(a for a in path if ins[a].mnemonic == "call")
            exits.add((calls, tuple(sorted(writes.items()))))
            continue
        if i.group(cs.CS_GRP_JUMP):
            pending.append((i.operands[0].imm, path))
            if i.mnemonic == "jmp":
                continue
        if pc + i.size == END:
            check(pc == 0x3cd828c and i.mnemonic == "call", "cold exit")
        else:
            pending.append((pc + i.size, path))
    check(seen == set(ins), "unvisited instructions")
    invalid = {0: 0}
    absent = {0: 2, 1: 0, 4: 0}
    flat = {0: 1, 1: "rdx", 2: "rsi", 3: "rax", 4: "rcx"}
    def signature(calls, words):
        return calls, tuple(sorted(words.items()))

    expected = {signature((0x3cd8166,), {0: 2}), signature((), absent)}
    for lower in [(), (0x3cd8184,), (0x3cd81ba,)]:
        for upper in [(), (0x3cd81d2,), (0x3cd81e8,)]:
            for result in (flat, invalid):
                expected.add(signature(lower + upper, result))
    check(exits == expected, "wrapper store set")
    return [dict(w) for w in {words for _, words in exits}]


def probe():
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        lib = tmp + "/libmargin.rlib"
        cmd = ["rustc", "+1.95.0", "--edition=2021", "-O"]
        for args in [
            ["--crate-type=lib", "--crate-name=margin", "src/node115-margin-tree-range/lib.rs", "-o", lib],
            [str(HERE / "probe.rs"), "--extern", "margin=" + lib, "-o", tmp + "/probe"],
        ]:
            subprocess.run(cmd + args, check=True)
        return subprocess.check_output([tmp + "/probe"], text=True)


def main():
    ins, code = windows()
    wrap = decode(code, START)
    writes = paths(wrap)
    print(len(wrap), "wrapper instructions, 20 structural call-site/store signatures")
    for pc, dest in [(0x38b532d, START), (0x38b54dd, START), (0x3cd8166, TREE),
                     (0x3cd8184, 0x4550ee0), (0x3cd81ba, 0x45510d0),
                     (0x3cd81d2, 0x45510d0), (0x3cd81e8, 0x4550ee0)]:
        check(ins[pc].mnemonic == "call" and ins[pc].operands[0].imm == dest, hex(pc))
    for pc, i in ins.items():
        if (START <= pc < END or 0x35c17b7 <= pc < 0x35c17ed or
            0x38b530a <= pc <= 0x38b534a or 0x38b54b8 <= pc <= 0x38b54fb or
            pc in (0x4550f0e, 0x4550f11, 0x45510fe, 0x4551101)):
            print(f"{pc:x} {i.mnemonic} {i.op_str}".rstrip())
    def tree_words(lo, hi):
        return stores((i for a, i in ins.items() if lo <= a < hi), "rdi", 1)

    tags = {tuple(sorted(w)): w for w in writes}
    # Distinguish the two single-store variants by value.
    invalid, tree = sorted((w for w in writes if len(w) == 1), key=lambda w: w[0])
    flat = tags[(0, 1, 2, 3, 4)]
    cases = {
        "invalid": (invalid, {}),
        "absent": (tags[(0, 1, 4)], {}),
        "gap": (tree | tree_words(0x35c17ba, 0x35c17c9), {}),
        "hit": (tree | tree_words(0x35c17ce, 0x35c17ed), dict(rsi=16, rbx=16, r10=0, r11=1)),
        "flat_gap": (flat, dict(rdx=800, rsi=800, rax=800, rcx=800)),
        "seam": (flat, dict(rdx=880, rsi=920, rax=800, rcx=840)),
    }
    for line in probe().splitlines():
        name, raw = line.split(" ", 1)
        stores_at_exit, values = cases.pop(name)
        expected = [2**64 - 1] * 7
        for word, value in stores_at_exit.items():
            expected[word] = values.get(value, value)
        check(json.loads(raw) == expected, (line, expected))
        print("MATCH", line)
    check(not cases, "missing probe")
    corrupt = bytearray(code)
    corrupt[0x3cd810a - START] = 0x76  # jb -> jbe
    try:
        paths(decode(bytes(corrupt), START))
    except ValueError as e:
        check(str(e) == "guard 0x3cd810a", str(e))
        print("REJECT double exclusion jb -> jbe")
    else:
        raise ValueError("accepted corrupt comparison")
    corrupt = bytearray(code)
    corrupt[0x3cd8196 - START] = 0x28
    try:
        paths(decode(bytes(corrupt), START))
    except ValueError as e:
        check(str(e) == "wrapper store set", str(e))
        print("REJECT absent root store displacement +0x20 -> +0x28")
    else:
        raise ValueError("accepted corrupt store")


if __name__ == "__main__":
    main()
