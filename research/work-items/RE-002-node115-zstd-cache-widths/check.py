"""Static Linux x86-64 node 115 cache width checks. No target execution."""
from argparse import ArgumentParser
from ctypes import c_int32
from hashlib import sha256
from pathlib import Path
import re
import runpy
import struct
import subprocess

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BODIES = [(0x61c1c10, 184, 4062284, "5e0346c7617df1d39733f50c79a429a0dd88290c0e46e1836e583da2d774ea83"),
          (0x61c1f30, 390, 4062985, "e750ae4caf28b6fd929eab133a899f665695bfa19cce0e525d64628264776b82")]


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def verify(root):
    node = root/"artifacts/node/115/hl-node"
    data = node.read_bytes()
    require(sha256(data).hexdigest() == TARGET, "node digest")
    print("node115", TARGET)
    phoff, = struct.unpack_from("<Q", data, 32)
    stride, count = struct.unpack_from("<HH", data, 54)
    headers = [struct.unpack_from("<IIQQQQQQ", data, phoff+i*stride) for i in range(count)]
    image = (root/"research/work-items/RE-002-node115-rocksdb-snappy-source-link/linked-code.bin").read_bytes()
    instructions = {}
    for start, length, offset, digest in BODIES:
        pos, = [o+start-va for k, flags, o, va, _, n, _, _ in headers
                if k == 1 and flags & 1 and va <= start and start+length <= va+n]
        body = data[pos:pos+length]
        require(sha256(body).hexdigest() == digest and image[offset:offset+length] == body, "full source link")
        print("source", hex(start), length, digest)
        listing = subprocess.check_output(["objdump", "-M", "intel", "-d", "--no-show-raw-insn",
                                           "--start-address="+hex(start), "--stop-address="+hex(start+length),
                                           str(node)], text=True)
        require(start != 0x61c1f30 or "_ZNSt6thread20hardware_concurrencyEv@plt" in listing, "thread count")
        for row in listing.splitlines():
            m = re.match(r"^\s*([0-9a-f]+):\s+(.*)", row)
            if m:
                instructions[int(m[1], 16)] = " ".join(m[2].split(" <")[0].split())
    expected = [
        (0x61c1c20, "cmp dil,0x7"), (0x61c1c24, "je 61c1c38"),
        (0x61c1c40, "mov r13d,edx"), (0x61c1c43, "mov r12,rcx"),
        (0x61c1c61, "mov DWORD PTR [rax+0x40],r13d"), (0x61c1c65, "mov QWORD PTR [rax+0x48],r12"),
        (0x61c1f42, "call 63f13a0"), (0x61c1f47, "mov edx,0x4"), (0x61c1f4c, "mov edi,0x1"),
        (0x61c1f51, "cmp eax,0x8"), (0x61c1f54, "jle 61c2048"),
        (0x61c1f60, "mov ecx,edx"), (0x61c1f62, "mov esi,edi"), (0x61c1f64, "add edx,0x1"),
        (0x61c1f67, "shl esi,cl"), (0x61c1f69, "cmp esi,eax"), (0x61c1f6b, "jl 61c1f60"),
        (0x61c1f6d, "mov ebx,0x1"), (0x61c1f72, "mov DWORD PTR [rbp+0x8],ecx"),
        (0x61c1f7c, "shl rbx,cl"), (0x61c1f82, "shr rax,0x39"), (0x61c1f86, "jne 61c1f94"),
        (0x61c1f88, "mov edi,0x40"), (0x61c1f8d, "shl rdi,cl"), (0x61c1f90, "add rdi,0x8"),
        (0x61c2048, "mov DWORD PTR [rbp+0x8],0x3"), (0x61c204f, "mov edi,0x208"),
        (0x61c2054, "mov ebx,0x8"), (0x61c2059, "jmp 61c1f94")]
    for addr, operation in expected:
        require(instructions[addr] == operation, hex(addr))
    print("static operations", len(expected))


def reference(value):
    eax = c_int32(value).value
    if eax <= 8:
        return 3, 8, 0x208
    # One full cycle of distinct low-five-bit shift counts.
    for ecx in range(4, 36):
        esi = c_int32(1 << (ecx % 32)).value
        if esi >= eax:
            return ecx, 1 << ecx, (64 << ecx)+8
    return "cycle"


def probes(models):
    def read(name):
        path = models/"tools"/("zstd_"+name+"_cache_115.py")
        print(path.name, sha256(path.read_bytes()).hexdigest())
        return runpy.run_path(str(path))

    dc, cc = read("decompress"), read("compress")
    d, q = 2**32, 2**64
    counts = sorted({(1 << bit)+delta for bit in range(3, 33) for delta in (-1, 0, 1)}
                    | {-1, 0, 1, 29, d+7, d+11, 2**57+1, q+8})
    errors, cycles = [], 0
    for n in counts:
        expected = reference(n)
        cycles += expected == "cycle"
        try:
            actual = dc["table_params"](n)
        except ValueError:
            actual = "cycle"
        except OverflowError:
            actual = "overflow"
        if actual != expected:
            errors.append(("table", n, actual, expected))
    print("shard probes", len(counts), "nonterminating cases", cycles, "mismatches", len(errors))
    require(cycles and reference(2**30) == (30, 2**30, 2**36+8), "upper threshold")
    before = len(errors)
    options = [-1, 0, 2, d-1, d+2, q-1, q+4]
    for third in options:
        for fourth in options:
            holder = cc["make_holder"](263, (q+6, 0, 0, 0, 0, 0), third, fourth,
                                       lambda: cc["create_cctx"](1, 0), cc["set_parameter"])
            actual = (holder["field_40"], holder["field_48"], holder["template"][0])
            expected = third % d, fourth % q, 6
            if actual != expected:
                errors.append(("holder", third, fourth, actual, expected))
    print("holder probes", len(options)**2, "mismatches", len(errors)-before)
    for row in errors:
        print(*row)
    return bool(errors)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--models", type=Path)
    args = parser.parse_args()
    verify(args.root)
    raise SystemExit(int(probes(args.models or args.root)))
