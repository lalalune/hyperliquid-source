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
for name in ("connect.rs", "connect/registration.rs", "Cargo.lock"):
    print(name, sha256((src/name).read_bytes()).hexdigest())
frame(0x2b13800, 0x2b13a23)
frame(0x2b782e0, 0x2b788de)
ops = decode([(0x2b13800, 0x2b138dc), (0x2b13968, 0x2b1398b),
              (0x2b782e0, 0x2b78369), (0x2b78447, 0x2b78465),
              (0x2b7862d, 0x2b7869e), (0x2b787d1, 0x2b78807)])
pins = {
    0x2b13868: "cmp rax, 2",
    0x2b1386c: "jne 0x2b13889",
    0x2b1386e: "mov edi, dword ptr [rsp + 4]",
    0x2b13878: "mov r12d, 2",
    0x2b1387e: "jmp 0x2b13968",
    0x2b13883: "mov rsi, qword ptr [rbx + 0x20]",
    0x2b13887: "jmp 0x2b138aa",
    0x2b138a0: "mov dword ptr [rbx + 0x18], esi",
    0x2b138a3: "mov qword ptr [rbx + 0x20], rbx",
    0x2b138af: "mov ecx, 1",
    0x2b138ba: "movzx eax, byte ptr [rsp + 0x11]",
    0x2b138bf: "cmp al, 3",
    0x2b138c1: "jne 0x2b138d1",
    0x2b138c3: "mov qword ptr [r14], 3",
    0x2b138ca: "mov al, 3",
    0x2b138d1: "cmp al, 2",
    0x2b138d3: "jne 0x2b138dc",
    0x2b13979: "mov al, 1",
    0x2b1397b: "mov byte ptr [rbx + 0x2c], al",
    0x2b78642: "call 0x2b13800",
    0x2b7864f: "cmp r15, 3",
    0x2b78653: "je 0x2b787eb",
    0x2b787eb: "mov byte ptr [r14], 3",
    0x2b787f4: "mov byte ptr [rax], 4",
    0x2b787fc: "mov qword ptr [rax], 3",
    0x2b78803: "mov al, 3",
    0x2b78805: "jmp 0x2b787d3",
}
controls(ops, pins, [(a, -1) for a in pins])


def imm(a):
    return ops[a].operands[-1].imm


def rip(a):
    return a + ops[a].size + ops[a].disp


rows = subprocess.check_output(["readelf", "-rW", node], text=True).splitlines()
for a, sym in [(0x2b13872, "close@GLIBC_2.2.5"), (0x2b138b4, "5cf22f0")]:
    row, = [r for r in rows if r.startswith(f"{rip(a):016x} ")]
    assert sym in row.split()
    print(row)
tags = bytes([ops[0x2b7862d].disp + ops[0x2b1397b].disp, imm(0x2b138ca),
              ops[0x2b78447].disp, imm(0x2b787eb),
              ops[0x2b78344].disp, imm(0x2b787f4),
              ops[0x2b787d3].disp, imm(0x2b78803)])
for i, (load, table, dest) in enumerate([
        (0x2b782fc, 0x2b78303, 0x2b78344), (0x2b7834d, 0x2b78359, 0x2b78447),
        (0x2b7844e, 0x2b78455, 0x2b7862d), (0x2b13812, 0x2b13816, 0x2b13883)]):
    offset, tag = tags[6-2*i:8-2*i]
    assert offset == ops[load].disp + (ops[0x2b7862d].disp if i == 3 else 0)
    base = rip(table)
    entry = image[base+4*tag:base+4*tag+4]
    assert base + struct.unpack("<i", entry)[0] == dest
    print(hex(offset), tag, hex(base), entry.hex(), hex(dest))
expected = bytearray()
counts = {}
for tag in [0, 1, 2, 0x100000002, 2**64-1]:
    for fd in [0, 47, 2**31-1]:
        for byte in range(256):
            if tag == imm(0x2b13868):
                branch, data = "close", struct.pack("<iQ", fd, 81)
            elif byte == imm(0x2b138bf):
                branch, data = "pending", tags+b"P"
            elif byte == imm(0x2b138d1):
                branch, data = "failed", tags+struct.pack("<Q", 61)
            else:
                branch, data = "check", tags+b"G"
            if branch not in counts:
                print(branch, tag, fd, byte, data.hex())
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
