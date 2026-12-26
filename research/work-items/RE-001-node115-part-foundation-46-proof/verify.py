"""From repo root, pass the pinned rustc-hex archive. No target execution."""
import hashlib
import platform
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

EXPECTED_TESTS_LOG_EXACT = ['test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test invalid_second_address_retains_its_interned_key_and_stops_iteration ... ok', 'test nested_prefix_rebases_offset_and_skipped_bytes_still_count ... ok', 'test split_precedes_padding_and_padding_precedes_decode ... ok', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test cache_paths_and_sizes_match_corpus_around_the_99999_100000_limit ... ok', 'test first_20000_fill_names_give_20000_distinct_keys_like_the_corpus_observation ... ok', 'test fold_overflow_domain_is_the_prior_packets_rule ... ok', 'test generated_letters_are_ten_capital_letters ... ok', 'test name_to_key_and_generated_letters_match_corpus_on_a_fresh_cache ... ok', 'test rows_intern_each_name_before_the_standin_parse_matches_corpus ... ok', 'test short_names_never_touch_the_cache_and_length_counts_bytes ... ok', 'test sip13_zero_key_matches_corpus_for_whole_byte_by_byte_and_split_writes ... ok', 'test three_scouting_values_computed_by_cpython_siphash13 ... ok', 'test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.31s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def tests_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_TESTS_LOG_EXACT else 'tests.log'

EXPECTED_OFFLINE_LOG_EXACT = ['RE-001-node115-part-foundation-46-proof a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'Linux x86_64 3.12.3 capstone 5.0.7 pyelftools 0.32', 'FDE cb1bd0 [150d640,150d941) 769 58b12f392e13d76fd1e8ddf128ab5824590ad68ddfc52768a553120f7496d69d', 'FDE 1051014 [155cd10,155cec7) 439 f48e8df2b75f6b6475d44c3b01b985d168505f99cb847ad37f6c041d93142558', 'FDE fdee6c [5c4dab0,5c4de69) 953 0bf601a26b2df3091d3c071fdef8f9b72630dc12ea27862204eae1b7ad881eea', 'prior linked iterator 953/953 raw', '155cdab ff158f31f804 call qword ptr [rip + 0x4f8318f]', 'RELATIVE 64dff40 -> 1546aa0', '155cdc2 ff15c03df804 call qword ptr [rip + 0x4f83dc0]', 'RELATIVE 64e0b88 -> 150d640', '150d7a2 488b2de733fd04 mov rbp, qword ptr [rip + 0x4fd33e7]', 'RELATIVE 64e0b90 -> 5c4dab0', '150d801 ff158933fd04 call qword ptr [rip + 0x4fd3389]', 'RELATIVE 64e0b90 -> 5c4dab0', '155cdc8 807c242801 cmp byte ptr [rsp + 0x28], 1', '155cdcd 7476 je 0x155ce45', 'rejected jle->jg: UTF-8 boundary predicate', '150d667 81ff30780000 cmp edi, 0x7830', '150d675 4883f828 cmp rax, 0x28', '150d679 0f82dd010000 jb 0x150d85c', '150d68c 803c02bf cmp byte ptr [rdx + rax], 0xbf', '150d690 0f8eb0010000 jle 0x150d846', '150d6a3 83fe30 cmp esi, 0x30', '150d6a6 0f85e9010000 jne 0x150d895', '150d73c 663905692943ff cmp word ptr [rip - 0xbcd697], ax', '150d74a 488d047526000000 lea rax, [rsi*2 + 0x26]', '150d752 488d0c51 lea rcx, [rcx + rdx*2]', '150d7b6 ffd5 call rbp', '150d7bc 83f803 cmp eax, 3', '150d7bf 747b je 0x150d83c', '150d7c1 0fb654242c movzx edx, byte ptr [rsp + 0x2c]', '150d7c6 488b4c242d mov rcx, qword ptr [rsp + 0x2d]', '150d7cb 410fb73424 movzx esi, word ptr [r12]', '150d7d5 410fb6742402 movzx esi, byte ptr [r12 + 2]', '150d7e0 83f802 cmp eax, 2', '150d7e3 0f85fe000000 jne 0x150d8e7', '150d7f1 4983fd14 cmp r13, 0x14', '150d7f5 75b9 jne 0x150d7b0', '150d807 837c242803 cmp dword ptr [rsp + 0x28], 3', '150d80c 752e jne 0x150d83c', '150d83c b801000000 mov eax, 1', '150d8e7 0fb674240e movzx esi, byte ptr [rsp + 0xe]', '150d8f1 0fb774240c movzx esi, word ptr [rsp + 0xc]', '150d8fb 89442438 mov dword ptr [rsp + 0x38], eax', '150d8ff 8854243c mov byte ptr [rsp + 0x3c], dl', '150d903 48894c243d mov qword ptr [rsp + 0x3d], rcx', '150d90d 6689442445 mov word ptr [rsp + 0x45], ax', '150d917 88442447 mov byte ptr [rsp + 0x47], al', '150d920 e88bf1fbff call 0x14ccab0', '150d929 c60301 mov byte ptr [rbx], 1', '5c4dbab c70702000000 mov dword ptr [rdi], 2', '5c4dbdf 49be0026000001000000 movabs r14, 0x100002600', '5c4dc73 c70703000000 mov dword ptr [rdi], 3', '5c4dd31 c70701000000 mov dword ptr [rdi], 1', '5c4de10 e80bfbffff call 0x5c4d920', '5c4de21 41c70700000000 mov dword ptr [r15], 0', '5c4de28 41895704 mov dword ptr [r15 + 4], edx', '5c4de2c 49895f08 mov qword ptr [r15 + 8], rbx', "150d73c -> 9400ac b'0x'", "150d846 -> 465c38 b'invalid Address'", "150d85c -> 465c77 b'string too short to be Address'", '150d895 -> 465c47 b"leading characters of Address string must be \'0\'"', 'rustc 1.95.0 (59807616e 2026-04-14)', 'standalone iterator extents [942] target 953', 'actual total=80549 ok/short/split/padding/char/length=[4110, 191, 30, 10820, 63353, 2045] mismatches=0', 'omit inner strip total=80549 ok/short/split/padding/char/length=[4110, 191, 30, 10820, 63353, 2045] mismatches=4972']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if tests_log_exact_mismatch(open(_exact_dir / 'tests.log').read().splitlines()):
    raise AssertionError('tests.log exact mismatch')
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


if not __debug__:
    raise SystemExit("assertions required")
packet = Path(__file__).resolve().parent
src = Path("src/node115-shortstring-intern")
target = Path("artifacts/node/115/hl-node")
archive = Path(sys.argv[1])
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert hashlib.sha256(target.read_bytes()).hexdigest() == digest
assert hashlib.sha256(archive.read_bytes()).hexdigest() == "3e75f6a532d0fd9f7f13144f392b6ad56a32696bfcd9c78f797f16bbb6f072d6"
print(packet.name, digest)
print(platform.system(), platform.machine(), platform.python_version(),
      "capstone", cs.__version__, "pyelftools", elftools.__version__)
f = target.open("rb")
elf = ELFFile(f)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, size):
    f.seek(next(elf.address_offsets(va, size)))
    data = f.read(size)
    assert len(data) == size
    return data


def body(record, start, size):
    # Both CIEs specify DW_EH_PE_pcrel | DW_EH_PE_sdata4.
    cie_delta, delta, length = struct.unpack("<IiI", read(record+4, 12))
    cie = record+4-cie_delta
    assert cie in (0xca6ed8, 0x103d604)
    assert read(cie+(16 if cie == 0xca6ed8 else 24), 1) == b"\x1b"
    assert record+8+delta == start and length == size
    data = read(start, size)
    print(f"FDE {record:x} [{start:x},{start+size:x})", size, hashlib.sha256(data).hexdigest())
    return data


def decode(data, start):
    ins = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in ins.values()) == len(data)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm in ins
    return ins


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


parser = body(0xcb1bd0, 0x150d640, 769)
rows = body(0x1051014, 0x155cd10, 439)
iterator = body(0xfdee6c, 0x5c4dab0, 953)
linked = packet.parent / "RE-002-node115-primitive-types-link/linked-code.bin"
assert iterator == linked.read_bytes()[7267:8220]
print("prior linked iterator 953/953 raw")
ins = decode(parser, 0x150d640)
it = decode(iterator, 0x5c4dab0)
row = {i.address: i for i in md.disasm(rows, 0x155cd10)}
slots = {0x64dff40: 0x1546aa0, 0x64e0b88: 0x150d640, 0x64e0b90: 0x5c4dab0}
rela = elf.get_section_by_name(".rela.dyn")
assert {a: v for a, typ, v in struct.iter_unpack("<QQq", rela.data())
        if a in slots and typ == 8} == slots
for i, slot in [(row[0x155cdab], 0x64dff40), (row[0x155cdc2], 0x64e0b88),
                (ins[0x150d7a2], 0x64e0b90), (ins[0x150d801], 0x64e0b90)]:
    assert i.address+i.size+i.disp == slot
    show(i)
    print(f"RELATIVE {slot:x} -> {slots[slot]:x}")
for a in (0x155cdc8, 0x155cdcd):
    show(row[a])


def split_check(code):
    cmp = code[0x150d68c]
    branch = code[0x150d690]
    if cmp.operands[-1].imm & 255 != 191 or (branch.mnemonic, branch.op_str) != ("jle", "0x150d846"):
        raise ValueError("UTF-8 boundary predicate")


split_check(ins)
bad = bytearray(parser)
bad[0x150d691-0x150d640] ^= 1
try:
    split_check(decode(bytes(bad), 0x150d640))
except ValueError as error:
    print("rejected jle->jg:", error)
else:
    raise AssertionError("corruption escaped")
for va in (0x150d667, 0x150d675, 0x150d679, 0x150d68c, 0x150d690, 0x150d6a3,
           0x150d6a6, 0x150d73c, 0x150d74a, 0x150d752, 0x150d7b6, 0x150d7bc,
           0x150d7bf, 0x150d7c1, 0x150d7c6, 0x150d7cb, 0x150d7d5, 0x150d7e0, 0x150d7e3, 0x150d7f1, 0x150d7f5, 0x150d807,
           0x150d80c, 0x150d83c, 0x150d8e7, 0x150d8f1, 0x150d8fb, 0x150d8ff, 0x150d903, 0x150d90d, 0x150d917, 0x150d920, 0x150d929):
    show(ins[va])
for va in (0x5c4dbab, 0x5c4dbdf, 0x5c4dc73, 0x5c4dd31, 0x5c4de10,
           0x5c4de21, 0x5c4de28, 0x5c4de2c):
    show(it[va])
for va, data in [(0x150d73c, b"0x"), (0x150d846, b"invalid Address"),
                 (0x150d85c, b"string too short to be Address"),
                 (0x150d895, b"leading characters of Address string must be '0'")]:
    i = ins[va]
    addr = va+i.size+i.disp
    assert read(addr, len(data)) == data
    print(f"{va:x} -> {addr:x}", data)
f.close()

rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust+["--version"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    d = Path(tmp)
    with tarfile.open(archive) as crate:
        (d/"hex.rs").write_bytes(crate.extractfile("rustc-hex-2.1.0/src/lib.rs").read())
    subprocess.run(rust+["--edition=2018", "--crate-name=rustc_hex", "--crate-type=rlib",
                         "-Copt-level=3", "-Coverflow-checks=yes", "--emit=obj,link",
                         "--out-dir", tmp, str(d/"hex.rs")], check=True)
    with (d/"rustc_hex.o").open("rb") as obj:
        sizes = [s["st_size"] for s in ELFFile(obj).get_section_by_name(".symtab").iter_symbols()
                 if "FromHexIter" in s.name and "4next" in s.name and s["st_size"]]
        print("standalone iterator extents", sizes, "target 953")
    subprocess.run(rust+["--edition=2024", "--crate-name=node115_shortstring_intern",
                         "--crate-type=rlib", "--out-dir", tmp, str(src/"lib.rs")], check=True)
    for mutant in (False, True):
        code = (src/"address.rs").read_text()
        if mutant:
            code = code.replace('tail.strip_prefix("0x").unwrap_or(tail)', "tail")
        (d/"address.rs").write_text(code)
        subprocess.run(rust+["--edition=2024", "--crate-name=cid_address",
                             "--extern", f"node115_shortstring_intern={d}/libnode115_shortstring_intern.rlib",
                             "--crate-type=rlib", "--out-dir", tmp, str(d/"address.rs")], check=True)
        subprocess.run(rust+["--edition=2024", str(src/"tests/offline/differential.rs"),
                             "--extern", f"rustc_hex={d}/librustc_hex.rlib",
                             "--extern", f"node115_shortstring_intern={d}/libnode115_shortstring_intern.rlib",
                             "--extern", f"cid_address={d}/libcid_address.rlib", "-L", tmp,
                             "-o", str(d/"compare")], check=True)
        result = subprocess.run([str(d/"compare")], capture_output=True, text=True)
        print("omit inner strip" if mutant else "actual", result.stdout.strip())
        assert result.returncode == (2 if mutant else 0), result.stderr
