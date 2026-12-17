"""Check the node 115 RocksDB stats seek formatting against its ELF and host libc."""
from argparse import ArgumentParser
from ctypes import CDLL, c_char_p, c_int, c_size_t, create_string_buffer
from hashlib import sha256
from pathlib import Path
import re
import runpy
import struct
import subprocess

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BODY = "99481d63cb6930a51e943124f28b200c292d324bc930bd68309a9e86eca23589"
FIRST, SIZE, OFFSET = 0x606ef50, 2511, 2879114


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify(root):
    node = root/"artifacts/node/115/hl-node"
    raw = node.read_bytes()
    require(sha256(raw).hexdigest() == TARGET, "node digest")
    print("node115", TARGET)
    phoff, = struct.unpack_from("<Q", raw, 32)
    stride, count = struct.unpack_from("<HH", raw, 54)
    headers = [struct.unpack_from("<IIQQQQQQ", raw, phoff+i*stride) for i in range(count)]

    def read(start, length):
        off, = [o+start-va for k, _, o, va, _, n, _, _ in headers
                if k == 1 and va <= start and start+length <= va+n]
        return raw[off:off+length]

    body = read(FIRST, SIZE)
    image = (root/"research/work-items/RE-002-node115-rocksdb-snappy-source-link/linked-code.bin").read_bytes()
    require(sha256(body).hexdigest() == BODY and body == image[OFFSET:OFFSET+SIZE], "full source link")
    print("source", hex(FIRST), SIZE, BODY)
    listing = subprocess.check_output(["objdump", "-M", "intel", "-d", "--no-show-raw-insn",
                                       "--start-address="+hex(FIRST), "--stop-address="+hex(FIRST+SIZE),
                                       str(node)], text=True)
    require("<__snprintf_chk@plt>" in listing and "<strlen@plt>" in listing, "imports")
    ins = {}
    for row in listing.splitlines():
        m = re.match(r"^\s*([0-9a-f]+):\s+(.*)", row)
        if m:
            ins[int(m[1], 16)] = " ".join(m[2].split(" <")[0].split())
    operations = [
        (0x606ef5c, "mov r12,rdi"), (0x606ef93, "mov r15,rsi"),
        (0x606efc4, "mov r9,QWORD PTR [r12+0x8]"), (0x606efc9, "lea r13,[rsp+0x1ad]"),
        (0x606efd4, "mov esi,0xb"), (0x606efe0, "mov ecx,0xb"), (0x606efe5, "mov edx,0x2"),
        (0x606efea, "mov rdi,r13"), (0x606efed, "cmp r15,r9"), (0x606eff0, "cmovae r9,r15"),
        (0x606eff4, "xor eax,eax"), (0x606eff6, "call 63f0f30"),
        (0x606effb, "mov BYTE PTR [rsp+0x1b7],0x0"), (0x606f006, "mov rdi,r13"),
        (0x606f009, "mov r14,QWORD PTR [rax+0x28]"),
        (0x606f00d, "mov QWORD PTR [rsp+0x80],r13"), (0x606f015, "call 63f0a80"),
        (0x606f01d, "mov QWORD PTR [rsp+0x88],rax"), (0x606f025, "lea rax,[rsp+0x80]"),
        (0x606f032, "mov rsi,rax"), (0x606f035, "call r14")]
    for address, op in operations:
        require(ins[address] == op, hex(address))
    location = 0x606efe0+struct.unpack_from("<i", body, 140)[0]
    require(location == 0x444749 and ins[0x606efd9].startswith("lea r8,[rip"), "format displacement")
    fmt = read(location, 6)
    require(fmt == b"%010d\0", "format literal")
    print("static operations", len(operations)+1, "format", hex(location), fmt.hex())
    return fmt


def probe(models, fmt):
    path = models/"tools/stats_snapshot_insert_115.py"
    print(path.name, sha256(path.read_bytes()).hexdigest())
    model = runpy.run_path(str(path))["format_seek_bound"]
    convert = CDLL(None).__snprintf_chk
    convert.restype = c_int
    # Array includes a guard byte outside the declared destination.
    def oracle(value):
        buf = create_string_buffer(b"!"*12, 12)
        n = convert(buf, c_size_t(11), c_int(2), c_size_t(11), c_char_p(fmt), c_int(value))
        require(n in (10, 11) and buf.raw[10:] == b"\0!" and len(buf.value) == 10, "buffer size")
        return buf.value, n

    d, q = 2**32, 2**64
    cases = [(7, 100), (100, 7), (0, 0), (9, d+3), (d+3, 9), (q+7, 8), (-1, 7)]
    cases.extend((1, x) for x in [2**31-1, 2**31, d-1, d+21, 9999999999, q-1, -1,
                                  d-1000000000, d-999999999, d-10])
    failures = truncated = 0
    for a, b in cases:
        chosen = max(a % q, b % q)
        expected, n = oracle(chosen)
        truncated += n == 11
        actual = model(a, b)
        failures += actual != expected
        print(a, b, "chosen", chosen, "required", n, "expected", expected, "observed", actual)
    require(truncated and oracle(2**31) == (b"-214748364", 11) and
            oracle(d-1) == (b"-000000001", 10), "signed conversion controls")
    print("pairs", len(cases), "truncated", truncated, "mismatches", failures)
    return bool(failures)


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--models", type=Path)
    args = parser.parse_args()
    raise SystemExit(int(probe(args.models or args.root, verify(args.root))))
