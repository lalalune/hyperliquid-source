"""Static decoder and offline Rust differential. No native target execution."""
import struct
import subprocess
import sys
import tempfile
from hashlib import sha256
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "draw"))
from check import frame, decode, controls, image, node

src = Path("src/node115-peer-queue")
for name in ("connect.rs", "connect/registration.rs", "connect/registration/completion.rs", "Cargo.lock"):
    print(name, sha256((src/name).read_bytes()).hexdigest())
for bounds in [(0x2b13800, 0x2b13a23), (0x2b782e0, 0x2b788de),
               (0x26ead80, 0x26eae15), (0x2a00a30, 0x2a00bb0),
               (0x2ac8b40, 0x2ac8bb8), (0x4784d00, 0x4784e17),
               (0x2b67e50, 0x2b69279)]:
    frame(*bounds)
ops = decode([(0x2b138ba, 0x2b1399a), (0x26ead80, 0x26eade5),
              (0x2a00a30, 0x2a00a70), (0x2ac8b40, 0x2ac8b91),
              (0x2b6804e, 0x2b680a3), (0x2b78313, 0x2b78322),
              (0x2b78411, 0x2b78447), (0x2b7856d, 0x2b7859f),
              (0x2b78647, 0x2b78783), (0x4784d00, 0x4784d6a)])
pins = {
    0x2b138bf: "cmp al, 3",
    0x2b138d1: "cmp al, 2",
    0x2b138da: "jmp 0x2b13944",
    0x2b138e2: "je 0x2b1398b",
    0x2b138e8: "mov dword ptr [rsp + 4], 0",
    0x2b138f0: "mov dword ptr [rsp + 8], 4",
    0x2b13902: "mov esi, 1",
    0x2b13907: "mov edx, 4",
    0x2b13912: "cmp eax, -1",
    0x2b13915: "je 0x2b13933",
    0x2b1391f: "jne 0x2b1393c",
    0x2b13931: "jmp 0x2b13968",
    0x2b1393c: "shl r15, 0x20",
    0x2b13940: "or r15, 2",
    0x2b13947: "call 0x26ead80",
    0x2b13952: "je 0x2b1395a",
    0x2b13963: "call 0x2abbe70",
    0x26ead88: "mov dword ptr [rdi + 0x18], 0xffffffff",
    0x26ead92: "je 0x26eaddf",
    0x26ead9f: "cmp byte ptr [rsi], 0",
    0x26eada2: "mov ecx, 0x160",
    0x26eada7: "mov eax, 0x240",
    0x26eadc3: "call 0x2a00a30",
    0x26eadd5: "mov edi, dword ptr [rsp + 0xc]",
    0x2a00a45: "mov edi, dword ptr [rdi + 0x40]",
    0x2a00a4a: "mov esi, 2",
    0x2ac8b52: "jne 0x2ac8b89",
    0x2b7841c: "jne 0x2b78438",
    0x2b78674: "call 0x2ac8b40",
    0x2b78698: "je 0x2b7856d",
    0x2b7870a: "je 0x2b7874b",
    0x2b7874b: "mov edx, dword ptr [rbx + 0x22]",
    0x2b7876c: "movzx ecx, word ptr [rbx + 0x26]",
    0x4784d61: "movups xmmword ptr [r14 + 0x10], xmm1",
}
controls(ops, pins, [(a, -1) for a in pins])
def imm(a):
    return ops[a].operands[-1].imm


def rip(a):
    return a + ops[a].size + ops[a].disp


rows = subprocess.check_output(["readelf", "-rW", node], text=True).splitlines()
for a, sym in [(0x2b1390c, "getsockopt@GLIBC_2.2.5"),
               (0x2b13933, "__errno_location@GLIBC_2.2.5"),
               (0x26eadd9, "close@GLIBC_2.2.5"), (0x2b13954, "close@GLIBC_2.2.5"),
               (0x2a00a51, "epoll_ctl@GLIBC_2.3.2"), (0x2b7877d, "4784d00")]:
    row, = [r for r in rows if r.startswith(f"{rip(a):016x} ")]
    assert sym in row.split()
    print(hex(a), row)
port = image[rip(0x2b68051):rip(0x2b68051)+2]
assert port == bytes.fromhex("a10f")
assert imm(0x2b68063) == imm(0x2b78706) == 0
for store, load in [(0x2b6805c, 0x2b7874b), (0x2b6805f, 0x2b7876c)]:
    assert ops[store].disp - ops[0x2b68069].disp == ops[load].disp - ops[0x2b7831e].disp
assert imm(0x26ead88) & 0xffffffff == imm(0x2b1394f) & 0xffffffff
assert ops[0x26ead88].disp == ops[0x2b1394c].disp == ops[0x2b138dc].disp
assert imm(0x2b13979) not in [0, imm(0x2ac8b4f)]
print(hex(rip(0x2b68051)), port.hex())


def trace(kind, fd, tag, rc, value, errno):
    data = b""
    if tag == imm(0x2b138bf):
        return "pending", b"P"
    if tag == imm(0x2b138d1):
        word = errno % 2**32
        branch = "readiness"
    else:
        if fd == imm(0x2b138df):
            return "invalid", b"I"
        data += b"G"
        if rc == imm(0x2b13912):
            data += b"E"
            value = errno
            branch = "errno"
        elif value == 0:
            return "connected", data+b"C"+bytes([203, 0, 113, 17])+port
        else:
            branch = "option"
        word = ((value % 2**32) << imm(0x2b1393c)) | imm(0x2b13940)
    if fd != imm(0x26ead8f):
        offset = imm(0x26eada2 if kind & 255 else 0x26eada7)
        data += struct.pack("<cQc", b"D", offset+ops[0x2a00a45].disp, b"X")
    data += b"R"
    if not word:
        return "fallback", data+b"M"
    return branch, data+struct.pack("<cQ", b"F", word)


expected = bytearray()
counts = {}
for kind in [0, 1, 256]:
    for fd in [-1, 0, 33]:
        for tag in [0, 1, 2, 3, 255]:
            for rc in [-2, -1, 0, 1]:
                for value in [-2**31, -1, 0, 115, 2**31-1]:
                    for errno in [0, 5, 111, -1]:
                        branch, data = trace(kind, fd, tag, rc, value, errno)
                        if branch not in counts:
                            print(branch, kind, fd, tag, rc, value, errno, data.hex())
                        counts[branch] = counts.get(branch, 0) + 1
                        expected.extend(data)
print(counts)
for mode in ["debug", "release"]:
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["cargo", "build", "--quiet", "--locked", "--offline",
                        "--manifest-path", src/"Cargo.toml", "--target-dir", tmp]
                       + (["--release"] if mode == "release" else []), check=True)
        out = Path(tmp)/mode
        probe = Path(tmp)/"probe"
        subprocess.run(["rustc", "--edition=2021", here/"probe.rs", "--extern",
                        f"node115_peer_queue={out}/libnode115_peer_queue.rlib",
                        "-L", f"dependency={out}/deps", "-o", probe], check=True)
        data = subprocess.check_output([probe])
        assert data == expected
        print(mode, sum(counts.values()), sha256(data).hexdigest())
