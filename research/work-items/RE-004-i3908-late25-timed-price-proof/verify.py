"""RE-004 #3908. Static ELF checks and native independent Rust tests only."""
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")


def digest(data):
    return sha256(data).hexdigest()


node = Path("artifacts/node/115/hl-node").read_bytes()
assert digest(node) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node #115", digest(node))
elf = ELFFile(BytesIO(node))
assert elf["e_machine"] == "EM_X86_64" and elf.little_endian
eh = elf.get_section_by_name(".eh_frame")
frames = CallFrameInfo(BytesIO(eh.data()), eh.data_size, eh["sh_addr"],
                       elf.get_dwarf_info().structs, True)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ins = {}


def read(addr, n):
    offset, = elf.address_offsets(addr, n)
    return node[offset:offset+n]


def body(record, addr, size, expected):
    h = frames._parse_entry_at(record - eh["sh_addr"]).header
    assert (h.initial_location, h.address_range) == (addr, size)
    data = read(addr, size)
    assert digest(data) == expected
    decoded = list(md.disasm(data, addr))
    assert sum(i.size for i in decoded) == size
    ins.update((i.address, i) for i in decoded)
    print(f"FDE {record:#x} [{addr:#x},{addr+size:#x})", len(decoded), expected)


body(0xe4e99c, 0x3be5790, 617, "c217f35544cc6b78e0fb52dbdd5df293aba55d854c0037c31470326ca3b451c1")
body(0x11beda0, 0x2f055b0, 1463, "13e264c9c8633c6735e193a9cc8ee93f6107f9d1b26384758a84ea6b27150661")
relative = {a: v for a, kind, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
            if kind == 8}


def rip(addr):
    i = ins[addr]
    assert i.operands[-1].mem.base == capstone.x86.X86_REG_RIP
    return addr + i.size + i.disp


for addr, dest in [(0x2f05600, 0x14c2c50), (0x2f0568c, 0x3be5790),
                   (0x3be57cb, 0x14c2c50)]:
    assert ins[addr].mnemonic == "call" and relative[rip(addr)] == dest
    print(f"{addr:#x} RELATIVE {rip(addr):#x} -> {dest:#x}")

for addr in (0x3be57a1, 0x3be57aa, 0x3be57f0, 0x3be589d, 0x3be59ec, 0x3be59f0, 0x2f055df, 0x2f055ea, 0x2f055f6,
             0x2f05639, 0x2f0563d, 0x2f0565e, 0x2f05669, 0x2f0566e,
             0x2f05686, 0x2f05689, 0x2f05692, 0x2f05696, 0x2f056b0,
             0x2f05758, 0x2f0575a, 0x2f0576e, 0x2f05792, 0x2f05819,
             0x2f0584f, 0x2f05852, 0x2f05857, 0x2f0585b, 0x2f05879,
             0x2f05889, 0x2f058aa, 0x2f058af):
    i = ins[addr]
    print(f"{addr:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")

# Follow only the four actual result tags, stopping before any payload use.
table = rip(0x2f056b0)
assert table == 0x642fe0
entries = read(table, 156 * 4)


def route(tag, data):
    pc = 0x2f0569b
    path = []
    rhs = None
    while pc not in (0x2f05758, 0x2f05884):
        assert len(path) < 16
        path.append(pc)
        i = ins[pc]
        pc += i.size
        if i.mnemonic == "cmp":
            rhs = i.operands[1].imm
        elif i.mnemonic == "add":
            tag = (tag + i.operands[1].imm) & 0xffffffff
        elif i.mnemonic == "lea":
            assert i.address == 0x2f056b0 and tag < 156
            pc = table + struct.unpack_from("<i", data, tag * 4)[0]
        else:
            assert rhs is not None, "cmp before conditional jump"
            if {"jg": tag > rhs, "ja": tag > rhs, "je": tag == rhs,
                "jne": tag != rhs}[i.mnemonic]:
                pc = i.operands[0].imm
    return pc, path + [pc]


for source in [0x3be57a1, 0x3be57f0, 0x3be589d, 0x3be59f0]:
    tag = ins[source].operands[1].imm
    end, path = route(tag, entries)
    assert end == (0x2f05884 if tag == 0x1a2 else 0x2f05758)
    print(f"tag {tag:#x}", " ".join(f"{pc:x}" for pc in path))

bad = bytearray(entries)
index = 0xc4 - 0x3d
print(f"table {table+4*index:#x}", entries[4*index:4*index+4].hex())
struct.pack_into("<i", bad, 4*index, 0x2f05884 - table)
assert route(0xc4, bad)[0] != 0x2f05758
print("control below-floor redirected to price detected")

base = rip(0x2f0566e)
assert base == 0x7cab68
raw = read(base, 2048)
divisors = struct.unpack("<256d", raw)
d = 1.0
for v in divisors:
    assert v == d
    d *= 10.0
assert digest(raw) == "c52e69e38a80111925c9dceceeb51ea0820b66a8619b1dc946a63449dbd70e09"
print("ELF divisors 256/256", digest(raw))
assert divisors[25] != float(10**25)

probe = """
use node115_base::{bucket_guard::BucketGuard, time::from_unix_millis};
use node115_timed_price::{gas_info, Auction};
fn main() {
    let mut slot = Auction { occupied: 0, reserved_08: u64::MAX,
        guard: BucketGuard::new(8), reserved_20: 0, start: 108, reserved_30: 1, floor: 100 };
    let now = from_unix_millis(4).unwrap();
    for d in 0..=255 {
        slot.occupied = 0;
        let open = gas_info(&slot, &now, &[0,d]);
        slot.occupied = 1;
        let closed = gas_info(&slot, &now, &[0,d]);
        assert!(open.end.is_none() && closed.current.is_none());
        println!("{} {} {}", open.start.to_bits(), open.current.unwrap().to_bits(),
                 closed.end.unwrap().to_bits());
    }
}
"""
crate = Path("src/node115-price-core/timed")
with tempfile.TemporaryDirectory(dir="work") as tmp:
    out = Path(tmp).resolve()
    env = dict(os.environ, TMPDIR=str(out), CARGO_TARGET_DIR=str(out),
               CARGO_BUILD_JOBS="1", RUST_TEST_THREADS="1")
    cmd = ["cargo", "+1.95.0", "test", "--locked", "--offline", "--release",
           "-j1", "--manifest-path", str(crate/"Cargo.toml")]
    print(" ".join(cmd))
    result = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(result.stderr[-1500:] + result.stdout[-1500:])
    tests = sorted(s for s in result.stdout.splitlines() if s.endswith(" ... ok"))
    assert len(tests) >= 6
    print(*tests, sep="\n")
    deps = out/"release/deps"
    args = ["rustc", "+1.95.0", "--edition=2021", "-O", "-L", f"dependency={deps}"]
    for name in ("node115_timed_price", "node115_base"):
        lib, = deps.glob(f"lib{name}-*.rlib")
        args.extend(["--extern", f"{name}={lib}"])
    subprocess.run(args + ["-", "-o", out/"probe"], input=probe, text=True, env=env, check=True)
    rows = subprocess.check_output([out/"probe"], env=env).splitlines()
    assert len(rows) == 256
    actual = b"".join(struct.pack("<QQQ", *map(int, row.split())) for row in rows)


def expected(scales):
    return b"".join(struct.pack("<ddd", 108 / d, 104 / d, float(2**64-1) / d) for d in scales)


assert actual == expected(divisors)
print("Rust vs ELF-scaled start/current/end 768/768", digest(actual))
changed = list(divisors)
changed[25] = float(10**25)
assert actual != expected(changed)
print("control decimal exponent 25 substitution detected")
