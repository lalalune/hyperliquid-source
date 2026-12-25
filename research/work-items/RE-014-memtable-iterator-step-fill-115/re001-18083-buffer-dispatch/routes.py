"""Static ELF VA paths only. Run from the repository root."""
import hashlib
import platform
import subprocess
from pathlib import Path

import capstone

NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
STEP, KEY = 0x5f08790, 0x5f05e10
BUFFER, READER, OTHER = 0x5f08851, 0x5f08961, 0x5f08928
DECODE = 0x61bd4f0


def load(verbose=False):
    if not __debug__:
        raise RuntimeError("requires Python assertions")
    blob = NODE.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == SHA

    def read(option):
        return subprocess.check_output(["readelf", option, NODE], text=True)

    if verbose:
        print("RE-001 #18083 node115", SHA)
        print(platform.system(), platform.machine(), platform.python_version(),
              "capstone", capstone.__version__, read("--version").splitlines()[0])
    section = next(x for x in read("-WS").splitlines() if " .text " in x)
    va, offset, size = (int(x, 16) for x in section.split("PROGBITS")[1].split()[:3])
    frames = read("-wf").splitlines()
    relocs = read("-Wr").splitlines()
    for slot, target in [(0x64cc688, STEP), (0x64cc698, KEY), (0x64ed7b0, KEY)]:
        row, = [x for x in relocs if x.startswith(f"{slot:016x} ")]
        assert row.split()[2:] == ["R_X86_64_RELATIVE", f"{target:x}"]
        if verbose:
            print(row)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    code = {}
    for start, end in [(STEP, 0x5f08a2b), (KEY, 0x5f05e7b)]:
        row, = [x for x in frames if " FDE " in x and f"pc={start:016x}..{end:016x}" in x]
        assert va <= start < end <= va + size
        if verbose:
            print(section, row, sep="\n")
        pos = start
        for i in md.disasm(blob[start-va+offset:end-va+offset], start):
            assert pos == i.address
            code[pos] = i
            if verbose:
                print(f"{pos:x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}".rstrip())
            pos += i.size
        assert pos == end
    return code


def check(code):
    for a in (0x5f0883d, 0x5f08918):
        i = code[a]
        assert i.mnemonic == "cmp" and i.op_str.startswith("rax, qword ptr [rip + ")
        assert a + i.size + i.disp == 0x64ed7b0
    for a in (BUFFER, READER, 0x5f05e2f):
        assert code[a].op_str == "qword ptr [rax + 0x18]"
    for a in (0x5f08870, 0x5f05e4d):
        assert code[a].operands[0].imm == DECODE
    assert code[OTHER].op_str == "rax"


def trace(code, pc, taken):
    calls = []
    seen = set()
    while pc not in (0x5f088b9, 0x5f05e68):
        assert pc not in seen
        seen.add(pc)
        ins = code[pc]
        if ins.mnemonic == "call":
            calls.append(pc)
        if ins.mnemonic.startswith("j") and (ins.mnemonic == "jmp" or taken[pc]):
            pc = ins.operands[0].imm
        else:
            pc += ins.size
    return calls


def routes(code, known, default, short, valid=True, status=False, pred=True):
    # Width zero, after the optional perf block. Branch inputs are hypothetical.
    return trace(code, 0x5f087ee, {
        0x5f0880c: False, 0x5f08823: not known, 0x5f0882d: not valid,
        0x5f08837: status, 0x5f0890f: not pred, 0x5f08844: not default,
        0x5f0891f: default, 0x5f08863: short,
    })


def main():
    code = load(True)
    check(code)
    for short in (False, True):
        standalone = trace(code, KEY, {0x5f05e3f: short, 0x5f05e66: False})
        assert standalone == [0x5f05e2f] + ([] if short else [0x5f05e4d])
        print("standalone short", short, *map(hex, standalone))
        for known in (False, True):
            for default in (False, True):
                calls = routes(code, known, default, short)
                prefix = [0x5f087f5, 0x5f087ff] + ([] if known else [0x5f0890b])
                suffix = [BUFFER] + ([] if short else [0x5f08870]) if default else [OTHER]
                assert calls == prefix + suffix
                print("short known default", short, known, default, *map(hex, calls))
    for args in (dict(valid=False), dict(status=True), dict(pred=False)):
        calls = routes(code, "pred" not in args, True, True, **args)
        assert calls == [0x5f087f5, 0x5f087ff] + ([0x5f0890b] if "pred" in args else [])
        print("rejected", args, *map(hex, calls))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    for a in (BUFFER, 0x5f0883d, 0x5f05e4d):
        altered = bytearray(code[a].bytes)
        altered[-1] ^= 1
        try:
            check({**code, a: next(md.disasm(bytes(altered), a))})
        except AssertionError:
            print("rejected last-byte bit flip", hex(a))
        else:
            raise AssertionError(hex(a))


if __name__ == "__main__":
    main()
