"""RE-001 #3906. Run with Python 3 from the checkout root."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import unpack
import subprocess
import sys
import capstone
import elftools
from elftools.elf.elffile import ELFFile
from elftools.common.utils import struct_parse
from elftools.common.construct_utils import ULEB128

EXPECTED_TESTS_LOG_EXACT = ['    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.02s', '     Running unittests lib.rs (work/c28/debug/deps/node115_file_write_lifecycle-6941483f83f4fda5)', '', 'running 7 tests', 'test tests::empty_payload_still_creates_and_truncates ... ok', 'test tests::interior_nul_is_rejected_before_open ... ok', 'test tests::open_failure_is_returned ... ok', 'test tests::overreport_after_progress_fails_at_the_remaining_slice - should panic ... ok', 'test tests::overwrites_existing_file_before_return ... ok', 'test tests::partial_writes_and_interrupts_advance_only_on_progress ... ok', 'test tests::zero_write_with_remaining_data_returns_write_zero ... ok', '', 'test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.08s', '', '   Doc-tests node115_file_write_lifecycle', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def tests_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_TESTS_LOG_EXACT else 'tests.log'

EXPECTED_BASELINE_LOG_EXACT = ['', 'running 7 tests', 'test tests::empty_payload_still_creates_and_truncates ... ok', 'test tests::interior_nul_is_rejected_before_open ... ok', 'test tests::open_failure_is_returned ... ok', 'test tests::overreport_after_progress_fails_at_the_remaining_slice - should panic ... FAILED', 'test tests::overwrites_existing_file_before_return ... ok', 'test tests::partial_writes_and_interrupts_advance_only_on_progress ... ok', 'test tests::zero_write_with_remaining_data_returns_write_zero ... FAILED', '', 'failures:', '', '---- tests::overreport_after_progress_fails_at_the_remaining_slice stdout ----', 'note: test did not panic as expected at work/base28.rs:199:8', '---- tests::zero_write_with_remaining_data_returns_write_zero stdout ----', '', "thread 'tests::zero_write_with_remaining_data_returns_write_zero' (208016) panicked at work/base28.rs:194:9:", 'assertion `left == right` failed', '  left: "write returned zero with bytes remaining"', ' right: "failed to write whole buffer"', 'note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace', '', '', 'failures:', '    tests::overreport_after_progress_fails_at_the_remaining_slice', '    tests::zero_write_with_remaining_data_returns_write_zero', '', 'test result: FAILED. 5 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s']

def baseline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_BASELINE_LOG_EXACT else 'baseline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if tests_log_exact_mismatch(open(_exact_dir / 'tests.log').read().splitlines()):
    raise AssertionError('tests.log exact mismatch')
if baseline_log_exact_mismatch(open(_exact_dir / 'baseline.log').read().splitlines()):
    raise AssertionError('baseline.log exact mismatch')


if not __debug__:
    sys.exit("assertions required")
target = Path("artifacts/node/115/hl-node")
src = Path("src/node115-file-write-lifecycle/lib.rs")
digest = sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-001 #3906 node #115", digest)
print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
print(src, sha256(src.read_bytes()).hexdigest())
elf = ELFFile(target.open("rb"))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def read(addr, size):
    off, = elf.address_offsets(addr, size)
    elf.stream.seek(off)
    return elf.stream.read(size)


def fde(addr, start, size):
    length, delta, offset, span, aug = unpack("<IIiIB", read(addr, 17))
    cie = addr + 4 - delta
    assert length >= 16 and addr + 8 + offset == start and span == size
    assert read(cie + 4, 5) == bytes(4) + b"\x01"
    print(f"FDE {addr:#x} CIE {cie:#x} [{start:#x},{start+span:#x})")
    if aug:
        assert aug == 4 and read(cie + 9, 10) == b"zPLR\0\x01\x78\x10\x07\x9b"
        assert read(cie + 23, 2) == b"\x1b\x1b"
        return addr + 17 + unpack("<i", read(addr + 17, 4))[0]
    assert read(cie + 9, 8) == b"zR\0\x01\x78\x10\x01\x1b"


def cleanup(table, call, pad):
    # Both call-site tables use omitted LPStart/type table and ULEB128 fields.
    assert table[:3] == b"\xff\xff\x01"
    stream = BytesIO(table[3:])
    def number():
        return struct_parse(ULEB128("value"), stream)
    size = number()
    end = stream.tell() + size
    hits = []
    while stream.tell() < end:
        start, length, landing, action = [number() for _ in range(4)]
        if start <= call < start + length:
            hits.append((landing, action))
            print(f"LSDA +{start:#x}..+{start+length:#x} call +{call:#x} pad +{landing:#x} action {action}")
    assert stream.tell() == end and hits == [(pad, 0)], "cleanup mismatch"


def decode(data, base):
    ins = {i.address: i for i in md.disasm(data, base)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins


def show(code, start, end):
    for a, i in code.items():
        if start <= a < end:
            print(f"{a:08x} {i.bytes.hex():18} {i.mnemonic} {i.op_str}".rstrip())


def rip(i):
    assert "rip" in i.op_str
    return i.address + i.size + i.disp


def guard(code):
    branch = code[0x5ca5308]
    assert branch.mnemonic == "jae" and branch.op_str == "0x5ca52e0", "unsigned progress guard"


base = 0x5ca5110
lsda = fde(0x13cd658, base, 657)
assert lsda == 0x3ffee8
fde(0xcc31bc, 0x16817e0, 200)
fde(0xcc3104, 0x1680e80, 44)
body = read(base, 657)
w = decode(body, base)
h = decode(read(0x16817e0, 200), 0x16817e0)
show(w, 0x5ca52cf, 0x5ca5310)
show(w, 0x5ca5349, 0x5ca5358)
show(w, 0x5ca536a, base + 657)
show(h, 0x16817e8, 0x1681828)
guard(w)
assert w[0x5ca5305].op_str == "rcx, rax" and w[0x5ca530a].op_str == "0x5ca5373"
assert w[0x5ca5300].op_str == "0x5ca536a"
assert h[0x16817eb].mnemonic == "jbe"
cleanup(read(lsda, 26), 0x5ca5383 - base, 0x5ca538d - base)
plt = decode(read(0x63f0a50, 6), 0x63f0a50)
assert w[0x5ca539c].op_str == "0x63f0a50"
slots = {
    rip(w[0x5ca52cf]): (6, "write"),
    rip(w[0x5ca5393]): (6, "close"),
    rip(plt[0x63f0a50]): (7, "_Unwind_Resume"),
    rip(w[0x5ca5383]): (8, 0x16817e0),
    rip(h[0x1681822]): (8, 0x1680e80),
    rip(w[0x5ca536a]): (8, 0x949bf3),
}
assert len(slots) == 6 and rip(w[0x5ca534f]) == rip(w[0x5ca5393])
symbols = elf.get_section_by_name(".dynsym")
for section in [".rela.dyn", ".rela.plt"]:
    for r in elf.get_section_by_name(section).iter_relocations():
        a = r["r_offset"]
        if a in slots:
            kind, dest = slots.pop(a)
            assert r["r_info_type"] == kind
            if kind == 8:
                assert r["r_addend"] == dest
            else:
                assert symbols.get_symbol(r["r_info_sym"]).name == dest
            print(hex(a), "->", hex(dest) if kind == 8 else dest)
assert not slots
message = read(0x949bf3, 28)
assert unpack("<QB", read(rip(w[0x5ca536a]) + 8, 9)) == (28, 23)
assert message == b"failed to write whole buffer"
fmt = b"\x12range start index \xc0\x22 out of range for slice of length \xc0\0"
assert read(rip(h[0x1681814]), len(fmt)) == fmt
print(message, fmt)

bad = bytearray(body)
bad[0x5ca5308 - base] = 0x77  # ja excludes equality
try:
    guard(decode(bytes(bad), base))
except AssertionError as err:
    assert str(err) == "unsigned progress guard"
    print("rejected JAE -> JA (exact count)")
else:
    sys.exit("accepted mutated branch")

obj = Path("work/foundation28.o")
obj.parent.mkdir(exist_ok=True)
cmd = ["rustc", "+1.95.0", "--edition=2021", "--crate-type", "lib", "-O",
       "--emit=obj", str(src), "-o", str(obj)]
print(subprocess.check_output(cmd[:2] + ["-V"], text=True).strip())
print(" ".join(cmd))
subprocess.run(cmd, check=True)
rust = ELFFile(obj.open("rb"))
name, = [s.name for s in rust.iter_sections() if s.name.startswith(".text.") and "10write_file" in s.name]
data = rust.get_section_by_name(name).data()
print(name, len(data))
code = decode(data, 0)
show(code, 0x167, 0x179)
show(code, 0x1ab, len(data))
assert code[0x16f].mnemonic == "jb" and code[0x16f].op_str == "0x1c7"
assert code[0x16a].op_str == "0x1ab"
sym = rust.get_section_by_name(".symtab")
refs = {r["r_offset"]: sym.get_symbol(r["r_info_sym"]) for r in
        rust.get_section_by_name(".rela" + name).iter_relocations()}
assert rust.get_section(refs[0x1ae]["st_shndx"]).data() == message
for pos, suffix in [(0x1d9, "16slice_index_fail"), (0x1ec, "close"), (0x1f4, "_Unwind_Resume")]:
    print(hex(pos), refs[pos].name)
    assert refs[pos].name.endswith(suffix)
cleanup(rust.get_section_by_name(".gcc_except_table." + name[6:]).data(), 0x1d7, 0x1e3)
print("PASS bounded comparison")
