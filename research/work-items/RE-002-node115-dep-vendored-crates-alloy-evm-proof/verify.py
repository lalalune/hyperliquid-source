"""Static #115 location and selected caller edges. Run from repository root."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
root = Path(__file__).resolve().parent.parent
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == sha
elf = ELFFile(io.BytesIO(data))
assert elf["e_machine"] == "EM_X86_64"
print("RE-002 #3929 Linux AMD64 node #115", sha)
print("python", sys.version.split()[0], "capstone", cs.__version__, "pyelftools", elftools.__version__)
inv = json.loads((root / "RE-002-node115-vendor-inventory/inventory.json").read_text(encoding="utf-8"))
assert inv["target"]["sha256"] == sha
assert [x for x in inv["vendored"] if x["directory"] == "alloy-evm"] == [
    dict(directory="alloy-evm", crate="alloy-evm", version_in_path=None,
         source_files=["src/eth/env.rs"])]
facts = json.loads((root / "RE-002-build-provenance/provenance-115.json").read_text(encoding="utf-8"))["facts"]
assert [x["evidence"] for x in facts if x["key"] == "crate.z_vendor_dir"
        and x["value"] == dict(dir="alloy-evm", version_in_path=None)] == [
            dict(file_offset="0x435cad", occurrences=1, section=".rodata")]
path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-evm/src/eth/env.rs"
assert data.count(b"z_vendor/alloy-evm/") == 1 and data.index(b"z_vendor/alloy-evm/") == 0x435cad


def read(section, va, n):
    s = elf.get_section_by_name(section)
    d = va - s["sh_addr"]
    assert 0 <= d <= s["sh_size"] - n
    off = s["sh_offset"] + d
    return data[off:off+n]


rel = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
       if t == 8}
loc = 0x648f510
assert [a for a, v in rel.items() if v == 0x435c90] == [loc]
assert read(".rodata", rel[loc], len(path)) == path
record = read(".data.rel.ro", loc, 24)
assert struct.unpack("<QQII", record) == (0, len(path), 136, 21)
print("RELATIVE", hex(loc), "->", hex(rel[loc]), path.decode(), record.hex())

frames = {0x2a07040: 10343, 0x433dc40: 2908, 0x1681da0: 25, 0x47354f0: 936}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
with open("work/index/node-115-fde.tsv") as f:
    next(f)
    for row in f:
        start, end, size, section, fde, cie, *_ = row.split()
        a = int(start, 16)
        if a not in frames:
            continue
        p = int(fde, 16)
        _, back, delta, n = struct.unpack("<IIiI", read(".eh_frame", p, 16))
        assert p+4-back == int(cie, 16) and p+8+delta == a
        assert n == frames[a] == int(size) == int(end, 16)-a and section == ".text"
        body = read(section, a, n)
        decoded = list(md.disasm(body, a))
        assert sum(i.size for i in decoded) == n
        ins.update((i.address, i) for i in decoded)
        print("FDE", fde, start, end, n, hashlib.sha256(body).hexdigest())
assert frames.keys() <= ins.keys()


def check(a, expected):
    i = ins[a]
    actual = (i.mnemonic + " " + i.op_str).strip()
    assert actual == expected, (hex(a), actual)
    print(hex(a), i.bytes.hex(), actual)


def rip(a, op, expected, indirect=False):
    i = ins[a]
    m = i.operands[-1].mem
    assert i.mnemonic == op and m.base == cs.x86.X86_REG_RIP
    address = a + i.size + m.disp
    assert (rel[address] if indirect else address) == expected
    print(hex(a), i.bytes.hex(), op, hex(address), "->", hex(expected))


check(0x2a07060, "mov r14, rdx")
check(0x2a0713c, "add r14, 0x1c78")
check(0x2a0715b, "mov rcx, r14")
rip(0x2a0715e, "call", 0x433dc40, True)
check(0x433dc51, "mov r14, rcx")
check(0x433dd1f, "mov qword ptr [rsp + 0x38], r14")
check(0x433de23, "mov rax, qword ptr [rsp + 0x38]")
check(0x433de28, "mov rbx, qword ptr [rax + 0x1d60]")
check(0x433de2f, "cmp rbx, -1")
branch = ins[0x433de33]


def validate_edge(raw):
    i, = md.disasm(raw, branch.address)
    assert i.mnemonic == "je" and i.operands[0].imm == 0x433e716
    assert i.address + i.size == 0x433de39


validate_edge(branch.bytes)
check(branch.address, "je 0x433e716")
bad = bytearray(branch.bytes)
bad[1] ^= 1
try:
    validate_edge(bad)
except AssertionError:
    print("rejected inverted edge", bad.hex())
else:
    raise AssertionError("accepted JNE")
for i in ins.values():
    if 0x433de39 <= i.address < 0x433df13:
        assert not i.group(cs.CS_GRP_JUMP) and not i.group(cs.CS_GRP_RET)
        if i.mnemonic == "call":
            assert i.address == 0x433de6f
        if any(i.reg_name(r) in ("rbx", "ebx", "bx", "bl", "bh") for r in i.regs_access()[1]):
            assert i.address == 0x433de93
check(0x433de6f, "call 0x432a680")
check(0x433de93, "inc rbx")
check(0x433dea2, "mov qword ptr [rsp + 0x158], rbx")
check(0x433df10, "mov rdx, rbx")
check(0x433df13, "call 0x47354f0")
rip(0x433e716, "lea", loc)
assert ins[0x433e716].op_str.startswith("rdi,")
rip(0x433e71d, "call", 0x1681da0, True)
check(0x433e723, "ud2")
check(0x1681da4, "mov rdx, rdi")
rip(0x1681da7, "lea", 0x46eadd)
check(0x1681dae, "mov esi, 0x39")
rip(0x1681db3, "call", 0x1680e80, True)
msg = read(".rodata", 0x46eadd, 0x39 >> 1)
assert msg == b"attempt to add with overflow"
print("message prefix", msg.decode())

# Check only the public expression. Never compile arbitrary archive contents.
pins = {
    "0.1.0-alpha.3": "vendor-census/org-block-importer",
    "0.36.0": "vendor-census/reth-workspace-v2.3.0",
    "0.37.1": "zforks-wave2-byte-matches/w2_alloy_evm",
    "0.39.0": "thinlto-wave3-census/w3_alloy25",
}
line = "            number: parent.number() + 1,"
if sys.argv[1:] == ["--archives"]:
    for version, folder in pins.items():
        lock = root / ("RE-002-node115-" + folder) / "Cargo.lock"
        pkg, = [x for x in tomllib.loads(lock.read_text(encoding="utf-8"))["package"] if x["name"] == "alloy-evm"]
        archive = Path(f"work/alloy-{version}.crate").read_bytes()
        digest = hashlib.sha256(archive).hexdigest()
        assert pkg["version"] == version and digest == pkg["checksum"]
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tf:
            name = f"alloy-evm-{version}/src/eth/env.rs"
            if version == "0.1.0-alpha.3":
                assert name not in tf.getnames()
                print(version, digest, "missing src/eth/env.rs")
                continue
            src = tf.extractfile(name).read()
            h = hashlib.sha256(src).hexdigest()
            assert h == "1144d65dfea8fcde234a2379ba5a8db4ea8c4c7891f829723a5ae4e66027fc49"
            line = src.decode().splitlines()[135]
            assert line == "            number: parent.number() + 1,"
            print(version, digest, "env.rs", h, "136", line.strip())
elif sys.argv[1:]:
    raise SystemExit("usage: verify.py [--archives]")

stub = """struct Parent(u64);
impl Parent { fn number(&self) -> u64 { self.0 } }
struct Input { number: u64 }
fn next(parent: Parent) -> Input {
    Input {
"""
tail = """
    }
}
fn main() {
    std::panic::set_hook(Box::new(|p| {
        let l = p.location().unwrap();
        println!("panic {}:{}", l.line(), l.column());
    }));
    for n in [0, i64::MAX as u64, u64::MAX - 1, u64::MAX] {
        print!("{n} -> ");
        if let Ok(x) = std::panic::catch_unwind(|| next(Parent(std::hint::black_box(n)))) {
            println!("{}", x.number);
        }
    }
}
"""
rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust + ["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as temp:
    source = Path(temp) / "env.rs"
    source.write_text(stub + "\n" * (135 - stub.count("\n")) + line + tail, encoding="utf-8")
    exe = Path(temp) / "probe"
    for flag in ["yes", "no"]:
        subprocess.run(rust + ["-O", "-C", "overflow-checks=" + flag, source, "-o", exe], check=True)
        out = subprocess.check_output([exe], text=True).splitlines()
        print("overflow-checks=" + flag, *out, sep="\n")
        assert out == ["0 -> 1", "9223372036854775807 -> 9223372036854775808",
                       "18446744073709551614 -> 18446744073709551615",
                       "18446744073709551615 -> " + ("panic 136:21" if flag == "yes" else "0")]
