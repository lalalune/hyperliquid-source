"""Offline static witness. Run from the repository root with python3 -I."""
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone

P = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OLD = Path("src/exchange/src/spot_dust_proceeds.rs")


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def check(ok):
    if not ok:
        raise ValueError("witness mismatch")


def read(at, size):
    with NODE.open("rb") as f:
        f.seek(at)
        data = f.read(size)
    check(len(data) == size)
    return data


check(digest(NODE) == SHA)
check(digest(OLD) == "bd28b7d142cd74dabdd8c919ebbb37458dee410f191d3167fc78221514a5db6e")
print(SHA, "capstone", capstone.__version__)
# Pinned .eh_frame FDE, signed PC-relative initial location.
fde = 0xca6ed8 + 0x59b8a0
size, cie, delta, length = struct.unpack("<IIiI", read(fde, 16))
start = fde + 8 + delta
check((size, cie, start, length) == (80, 0x205178, 0x3bfaec0, 1924))
print("FDE", hex(start), hex(start + length))
rel = {a: v for a, t, v in struct.iter_unpack("<QQq", read(0x6be8, 0x163cc8))
       if t == 8 and a in (0x6476690, 0x6487478, 0x64df830, 0x64e4ea8)}
check(rel == {0x6476690: 0x444e61, 0x6487478: 0x43f393,
              0x64df830: 0x1680c10, 0x64e4ea8: 0x4524e40})
for a, v in sorted(rel.items()):
    print("RELATIVE", hex(a), hex(v))
for a, expected in [(0x6476690, (b"l1/src/spot_clearinghouse/types.rs", 159, 50)),
                    (0x6487478, (b"l1/src/qtys/impl_wei.rs", 6, 1))]:
    n, line, col = struct.unpack("<QII", read(a - 0x2000 + 8, 16))
    check((read(rel[a], n), line, col) == expected)
    print(hex(a), *expected)

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
body = read(start - 0x1000, length)
print("FDE body SHA256", hashlib.sha256(body).hexdigest())
decoded = {i.address: i for i in md.disasm(body, start)}
ranges = [(0x3bfb25d, 0x3bfb28d), (0x3bfb5af, 0x3bfb5be)]
rows = []
for lo, hi in ranges:
    while lo < hi:
        i = decoded[lo]
        print(hex(lo), i.bytes.hex(), i.mnemonic, *([i.op_str] if i.op_str else []))
        rows.append(i.mnemonic + " " + i.op_str if i.op_str else i.mnemonic)
        lo += i.size
    check(lo == hi)
for va, dest in [(0x3bfb27a, 0x6487478), (0x3bfb281, 0x64e4ea8),
                 (0x3bfb5af, 0x6476690), (0x3bfb5b6, 0x64df830)]:
    i = decoded[va]
    check(va + i.size + i.disp == dest)


def verify(rows):
    check(rows == [
        "mov r14, rax", "mov rax, qword ptr [rax]", "sub rax, rbx",
        "jb 0x3bfb5af", "mov qword ptr [r14], rax",
        "mov rax, qword ptr [r14 + 8]", "sub rax, rbx", "jae 0x3bfb289",
        "xor edi, edi", "lea rsi, [rip + 0x288c1f7]",
        "call qword ptr [rip + 0x28e9c21]", "xor eax, eax",
        "mov qword ptr [r14 + 8], rax", "lea rdi, [rip + 0x287b0da]",
        "call qword ptr [rip + 0x28e4274]", "ud2"])


verify(rows)
for k, bad in [(3, "jae 0x3bfb5af"), (7, "ja 0x3bfb289"), (11, "xor edi, edi")]:
    altered = rows.copy()
    altered[k] = bad
    try:
        verify(altered)
    except ValueError:
        print("rejected decoded substitution", rows[k], "->", bad)
    else:
        raise ValueError("accepted substitution")

rust = ["rustup", "run", "1.95.0", "rustc"]
print(subprocess.check_output(rust + ["-V"], text=True).strip())
with tempfile.TemporaryDirectory() as td:
    exe = Path(td) / "test"
    src = P / "debit.rs"
    flags = rust + ["-O", "--edition=2021", "--test"]
    subprocess.run(flags + [src, "-o", exe], check=True)
    print(subprocess.check_output([exe, "--nocapture"], text=True).strip())
    mutant = Path(td) / "wrong.rs"
    mutant.write_text(src.read_text(encoding="utf-8").replace("report(*pair);", "pair[1] = 0; report(*pair);"), encoding="utf-8")
    subprocess.run(flags + [mutant, "-o", exe], check=True)
    failure = subprocess.run([exe], capture_output=True, text=True)
    check(failure.returncode == 101 and "assertion" in failure.stdout)
    print("rejected premature hold write", failure.returncode)
    for name in ("a.o", "b.o"):
        subprocess.run(rust + ["-O", "--edition=2021", "--target", "x86_64-unknown-linux-gnu",
                               "--crate-type=lib", "--emit=obj", src, "-o", Path(td) / name],
                       check=True, cwd=P)
    a, b = (Path(td) / name for name in ("a.o", "b.o"))
    check(a.read_bytes() == b.read_bytes())
    print("two equal Linux objects", a.stat().st_size, digest(a))
