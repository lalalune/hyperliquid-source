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
for name in ("lib.rs", "attempt.rs", "connect.rs", "current.rs", "draw.rs", "Cargo.lock"):
    print(name, sha256((src/name).read_bytes()).hexdigest())
for bounds in [(0x475b2e0, 0x475b3ef), (0x475b210, 0x475b2de),
               (0x2b782e0, 0x2b788de), (0x2b13800, 0x2b13a23)]:
    frame(*bounds)
ops = decode([(0x475b2e0, 0x475b3ef), (0x475b210, 0x475b236),
              (0x2b7854a, 0x2b78647), (0x2b78411, 0x2b78447),
              (0x2b786b6, 0x2b786e1), (0x2b13800, 0x2b1385e)])
pins = {
    0x475b2fc: "mov esi, 0x80801",
    0x475b30b: "js 0x475b335",
    0x475b33d: "shl rax, 0x20",
    0x475b341: "or rax, 2",
    0x475b345: "mov qword ptr [rbx + 8], rax",
    0x475b349: "mov dword ptr [rbx], 1",
    0x475b393: "jns 0x475b3b1",
    0x475b39f: "shl rdi, 0x20",
    0x475b3a3: "or rdi, 2",
    0x475b3a7: "cmp eax, 0x73",
    0x475b3aa: "jne 0x475b3c8",
    0x475b3ac: "call 0x475b210",
    0x475b21a: "and eax, 3",
    0x475b223: "jb 0x475b22a",
    0x475b3b1: "mov dword ptr [rbx + 4], ebp",
    0x475b3b4: "mov dword ptr [rbx], 0",
    0x475b3c8: "mov qword ptr [rbx + 8], rdi",
    0x475b3cc: "mov dword ptr [rbx], 1",
    0x2b78613: "jne 0x2b7854a",
    0x2b78620: "mov dword ptr [rbx + 0xb8], eax",
    0x2b78626: "mov byte ptr [rbx + 0xbc], 0",
    0x2b78642: "call 0x2b13800",
    0x2b13829: "mov ebp, dword ptr [rbx + 0x28]",
    0x2b13851: "mov edx, 3",
    0x2b13859: "call 0x5cf24b0",
    0x2b7854a: "mov r13, qword ptr [rsp + 0xb0]",
    0x2b78599: "je 0x2b78411",
    0x2b7841c: "jne 0x2b78438",
    0x2b78442: "jmp 0x2b786b6",
    0x2b786dc: "call 0x2a026d0",
}
controls(ops, pins, [(a, -1) for a in pins])


def rip(a):
    return a + ops[a].size + ops[a].disp


rows = subprocess.check_output(["readelf", "-rW", node], text=True).splitlines()
for a, sym in [(0x475b303, "socket"), (0x475b38b, "connect"),
               (0x475b335, "__errno_location"), (0x475b395, "__errno_location"),
               (0x475b3d4, "close")]:
    row, = [r for r in rows if r.startswith(f"{rip(a):016x} ")]
    assert sym+"@GLIBC_2.2.5" in row.split()
    print(row)
t = rip(0x2b13816)
assert t + struct.unpack_from("<i", image, t)[0] == 0x2b13826
print(hex(t), image[t:t+4].hex(), "0x2b13826")
assert ops[0x2b78620].disp - ops[0x2b7862d].disp == ops[0x2b13829].disp
assert ops[0x2b78626].disp - ops[0x2b7862d].disp == ops[0x2b13812].disp
assert ops[0x2b7854a].disp - ops[0x2b785f8].disp == ops[0x475b3c8].disp
assert ops[0x2b78619].disp - ops[0x2b785f8].disp == ops[0x475b3b1].disp


def imm(a):
    return ops[a].operands[-1].imm


def record(fd, rc, errno):
    # Tag zero from first-connect selects the displacement alone.
    data = struct.pack("<ciii", b"S", ops[0x475b2f4].disp, imm(0x475b2fc), 0)
    if fd < 0:
        return data + struct.pack("<ccIi", b"E", b"F", imm(0x475b341), errno), "socket"
    data += struct.pack("<ciH2s4s8x", b"C", fd, imm(0x475b366),
                        image[0x607018:0x60701a][::-1], bytes([192, 0, 2, 7]))
    if rc < 0:
        data += b"E"
        packed = (errno % 2**32 << imm(0x475b39f)) | imm(0x475b3a3)
        if errno != imm(0x475b3a7):
            return data + struct.pack("<cicQ", b"X", fd, b"F", packed), "close"
        # Tag 2 takes the unsigned below branch before any indirect cleanup.
        assert ((packed & imm(0x475b21a)) + ops[0x475b21d].disp) % 2**32 < imm(0x475b220)
    return data + struct.pack("<ciI", b"R", fd, imm(0x2b13851)), "progress" if rc < 0 else "direct"


expected = bytearray()
counts = {}
for fd in [-2**31, -1, 0, 9, 2**31-1]:
    for rc in [-2**31, -1, 0, 1, 2**31-1]:
        for errno in [*range(-1, 256), -2**31, 2**31-1, 0x10073]:
            data, branch = record(fd, rc, errno)
            if branch not in counts:
                print(branch, fd, rc, errno, data.hex())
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
