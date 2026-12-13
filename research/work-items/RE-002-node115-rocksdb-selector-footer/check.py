"""Static #115 flag and key-footer checks. Only the local Python model runs."""
import argparse
from hashlib import sha256
from pathlib import Path
import re
import runpy
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[3]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MODEL = "tools/selector_dispatch_6a820_115.py"
BODIES = [(0x5f6a820, 908, 1950256, "fac58d899ff2bea5c2c17c4982705d63a2621d5c44165fc2b452f9ac214756db"),
          (0x5eaa060, 171, 1295812, "b2afaae9243e4aa4ad1054fc18be7099dcf246b9c03a9e682e6391adf891d1e3")]


def require(ok, name):
    if not ok:
        raise ValueError(name)


def static(root):
    target = root/"artifacts/node/115/hl-node"
    raw = target.read_bytes()
    require(sha256(raw).hexdigest() == TARGET, "wrong node")
    print("node115", TARGET)
    count, = struct.unpack_from("<H", raw, 56)
    start, = struct.unpack_from("<Q", raw, 32)
    step, = struct.unpack_from("<H", raw, 54)
    segments = [struct.unpack_from("<IIQQQQQQ", raw, start+step*n) for n in range(count)]

    def read(va, size):
        off, = [o+va-a for t, _, o, a, _, length, _, _ in segments
                if t == 1 and a <= va and va+size <= a+length]
        return raw[off:off+size]

    source = (root/"research/work-items/RE-002-node115-rocksdb-snappy-source-link/linked-code.bin").read_bytes()
    ins = {}
    for va, length, offset, digest in BODIES:
        code = read(va, length)
        require(code == source[offset:offset+length] and sha256(code).hexdigest() == digest, "full source body")
        print("source", hex(va), length, digest)
        output = subprocess.check_output(["objdump", "-d", "-M", "intel", "--no-show-raw-insn",
                                          "--start-address="+hex(va), "--stop-address="+hex(va+length),
                                          str(target)], text=True)
        for line in output.splitlines():
            m = re.match(r"^\s*([0-9a-f]+):\s+(.*)", line)
            if m:
                ins[int(m[1], 16)] = " ".join(m[2].split(" <")[0].split())
    for addr, expected in [
            (0x5f6a82d, "mov r13,r8"), (0x5f6a84f, "test sil,sil"), (0x5f6a852, "jne 5f6a920"),
            (0x5f6a858, "cmp QWORD PTR [rdx],0x0"), (0x5f6a85c, "je 5f6a8f8"), (0x5f6a862, "test rcx,rcx"),
            (0x5f6a865, "je 5f6aaa0"), (0x5f6aaa0, "test r8,r8"), (0x5f6aaa3, "je 5f6aa8c"),
            (0x5f6aa8c, "mov eax,0x1"), (0x5f6aa91, "jmp 5f6a8fa"), (0x5f6a920, "mov ebx,esi"),
            (0x5f6a922, "test rcx,rcx"), (0x5f6a925, "je 5f6aa30"), (0x5f6aa30, "xor edx,edx"),
            (0x5f6aa32, "jmp 5f6a9b9"), (0x5f6a9b9, "cmp rdx,QWORD PTR [rbp+0x0]"),
            (0x5f6a9bd, "jae 5f6a8f8"), (0x5f6a8f8, "xor eax,eax"), (0x5f6a9c3, "mov eax,ebx"),
            (0x5f6a9c5, "test r13,r13"), (0x5f6a9c8, "je 5f6a8fa"),
            (0x5f6a826, "mov r10,rcx"), (0x5f6a935, "movdqu xmm0,XMMWORD PTR [r10]"),
            (0x5f6a949, "lea r15,[rsp+0x20]"), (0x5f6a951, "movabs rsi,0xffffffffffffff"),
            (0x5f6a960, "movzx eax,BYTE PTR [rax]"), (0x5f6a963, "mov QWORD PTR [rsp+0x30],rsi"),
            (0x5f6a968, "mov rsi,r15"), (0x5f6a974, "mov BYTE PTR [rsp+0x38],al"),
            (0x5f6a97d, "movaps XMMWORD PTR [rsp+0x20],xmm0"), (0x5f6a982, "call 5eaa060"),
            (0x5eaa072, "mov rbx,rsi"), (0x5eaa079, "mov rdx,QWORD PTR [rsi+0x8]"),
            (0x5eaa0a4, "mov rax,QWORD PTR [rbx+0x10]"), (0x5eaa0a8, "movzx edx,BYTE PTR [rbx+0x18]"),
            (0x5eaa0b0, "shl rax,0x8"), (0x5eaa0b4, "or rax,rdx"), (0x5eaa0b7, "mov QWORD PTR [rsp],rax"),
            (0x5eaa0c1, "mov rsi,rsp"), (0x5eaa0c4, "mov edx,0x8"), (0x5eaa0cc, "call 63f0f40")]:
        require(ins[addr] == expected, hex(addr))
    require(ins[0x5f6a942].startswith("lea rax,[rip") and ins[0x5f6a942].endswith("# 9702ab")
            and read(0x9702ab, 1) == b"\x16", "tag")
    require([ins[a] for a in sorted(ins) if 0x5f6a8fa <= a <= 0x5f6a91c] ==
            ["mov rdx,QWORD PTR [rsp+0x68]", "sub rdx,QWORD PTR fs:0x28", "jne 5f6ab9b",
             "add rsp,0x78", "pop rbx", "pop rbp", "pop r12", "pop r13", "pop r14", "pop r15", "ret"],
            "normal epilogue retains eax")
    packed = ((0x00ffffffffffffff << 8) | 0x16).to_bytes(8, "little")
    require(packed == bytes.fromhex("16 ff ff ff ff ff ff ff"), "packed key")
    return packed


def check(root, model):
    footer = static(root)
    print("model", sha256(model.read_bytes()).hexdigest())
    dispatch = runpy.run_path(str(model))["SelectorDispatch"]
    seen = []
    result = dispatch(1, 1, [], (b"key!", (1 << 64)+3), None, None, lambda b: seen.append(b) or 0).run()
    print("key expected", (b"key"+footer).hex(), "observed", seen[0].hex())
    legacy = bytes.fromhex("16 f8 ff ff ff ff ff ff")
    require(footer != legacy, "wrong footer control")
    bad = [0, 0, 0]
    for high in (0, 0x100, 0x80000000, 0xffffff00, 0x100000000):
        for low in range(256):
            flag = high | low
            want = (flag & 0xffffffff) if low else 1
            actual = dispatch(flag, 1, [], None, None, None, None).run()
            zero = dispatch(flag, 0, [], None, None, None, None).run()
            bad[0] += actual != want
            bad[1] += zero != 0
            if flag in (0x100, 0x101, 0x80000001, 0xffffffff, 0x100000001):
                print("flag", hex(flag), "expected", hex(want), "observed", hex(actual))
            if low:
                x = dispatch(flag, 1, [], (b"", 0), None, None, lambda _: 0).run()
                bad[2] += x != want
    print("mismatches null-start/1280 empty/1280 found/1275", *bad)
    return int(any(bad) or result != 1 or seen != [b"key"+footer])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--model", type=Path)
    args = parser.parse_args()
    raise SystemExit(check(args.root, args.model or args.root/MODEL))
