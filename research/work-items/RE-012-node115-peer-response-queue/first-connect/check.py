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
for bounds in [(0x2cc1120, 0x2cc971b), (0x2b67e50, 0x2b69279),
               (0x2b782e0, 0x2b788de), (0x475b2e0, 0x475b3ef)]:
    frame(*bounds)
ops = decode([(0x2cc510d, 0x2cc5134), (0x2cc5255, 0x2cc52c4),
              (0x2b67e50, 0x2b67f2d), (0x2b6804e, 0x2b680a3),
              (0x2b782e0, 0x2b78344), (0x2b7836d, 0x2b78411),
              (0x2b7859f, 0x2b7860b), (0x475b2e0, 0x475b314),
              (0x475b351, 0x475b391)])
pins = {
    0x2cc5114: "mov word ptr [r15 + 0x2cd], 0",
    0x2cc5281: "mov edx, 0x550",
    0x2cc528c: "lea rdi, [r15 + 0xb38]",
    0x2cc5293: "mov edx, 0x550",
    0x2cc52a8: "lea rbp, [r15 + 0xb38]",
    0x2cc52bf: "call 0x2b67e50",
    0x2b67ec3: "movzx eax, byte ptr [rbx + 0x1ee]",
    0x2b67ee6: "movzx eax, word ptr [rbx + 0x1ef]",
    0x2b67eed: "mov word ptr [rbx + 0x1e8], ax",
    0x2b67ef4: "mov eax, dword ptr [rbx + 0x1e0]",
    0x2b67f00: "movzx ecx, byte ptr [rbx + 0x1ed]",
    0x2b67f28: "jmp 0x2b6804e",
    0x2b68058: "movzx ecx, word ptr [rdx + rcx*2]",
    0x2b6805c: "mov dword ptr [rbx + 0x72], eax",
    0x2b6805f: "mov word ptr [rbx + 0x76], cx",
    0x2b68063: "mov word ptr [rbx + 0x70], 0",
    0x2b68082: "mov byte ptr [rbx + 0x2e0], 0",
    0x2b6809e: "call 0x2b782e0",
    0x2b782fc: "movzx eax, byte ptr [rsi + 0xe8]",
    0x2b783ae: "movzx ecx, word ptr [rbx + 0x6e]",
    0x2b783b7: "mov ecx, dword ptr [rbx + 0x6a]",
    0x2b7840b: "jne 0x2b7859f",
    0x475b312: "je 0x475b351",
    0x475b351: "movzx eax, word ptr [r14 + 6]",
    0x475b356: "rol ax, 8",
    0x475b35a: "add r14, 2",
    0x475b361: "mov edx, 0x10",
    0x475b366: "mov si, 2",
    0x475b377: "mov dword ptr [rsp + 0x10], edi",
}
controls(ops, pins, [(a, -1) for a in pins])


def rip(a):
    return a + ops[a].size + ops[a].disp


rows = subprocess.check_output(["readelf", "-rW", node], text=True).splitlines()
for a, sym in [(0x2cc527a, 'memcpy@GLIBC_2.14'), (0x2b78605, '475b2e0'),
               (0x475b303, 'socket@GLIBC_2.2.5'), (0x475b38b, 'connect@GLIBC_2.2.5')]:
    row, = [r for r in rows if r.startswith(f"{rip(a):016x} ")]
    assert sym in row.split()
    print(row)

for a, dest in [(0x2b67eca, 0x2b67edf), (0x2b78303, 0x2b78313)]:
    t = rip(a)
    assert t + struct.unpack_from("<i", image, t)[0] == dest
    print(hex(t), image[t:t+4].hex(), hex(dest))
table = rip(0x2b68051)
port = image[table:table+2]
assert table == 0x607018 and port == bytes.fromhex("a10f")
print(hex(table), port.hex())
# Prior builder maps +0x150 to +0x70. The two further copies preserve offsets.
assert ops[0x2cc5114].disp - 0x150 + 0x70 == ops[0x2b67f00].disp
assert ops[0x2cc510d].disp - 0x150 + 0x70 == ops[0x2b67ef4].disp
assert ops[0x2cc511e].disp - 0x150 + 0x70 == ops[0x2b67ee6].disp
assert ops[0x2b68082].disp - ops[0x2b68089].disp == ops[0x2b782fc].disp
expected = bytearray()
for a in range(256):
    for b in range(256):
        key = bytes([a, b, 255-b, 255-a])
        if a % 2:
            key = bytes([b, a, 255-a, 255-b])
        addr = bytearray(ops[0x475b361].operands[1].imm)
        base = ops[0x475b384].disp
        struct.pack_into("<H", addr, ops[0x475b36d].disp-base, ops[0x475b366].operands[1].imm)
        struct.pack_into("2s", addr, ops[0x475b372].disp-base, port[::-1])
        struct.pack_into("4s", addr, ops[0x475b377].disp-base, key)
        delta = struct.unpack_from("<d", image, 0x459718 if a else 0x4593d0)[0]
        expected.extend(struct.pack("<B4sBBqI", 0, key, a, b, int(delta)-7, 999999999) + addr)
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
        print(mode, len(data)//35, sha256(data).hexdigest(), data[:35].hex(), data[-35:].hex())
