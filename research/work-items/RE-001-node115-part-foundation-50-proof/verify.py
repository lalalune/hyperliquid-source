"""RE-001 #3906. Static ELF comparison and independent Rust tests only."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #3906 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', 'FDE 0xecfb5c [0x45514d0,0x4551523) ordinary flow instructions=31', 'terminal call 0x3d6edc8 0x63f0a50', 'FDE 0x126017c [0x3d6e9d0,0x3d6edcd) ordinary flow instructions=226', 'FDE 0xe8cf50 [0x4230410,0x42306ea) ordinary flow instructions=196', '0x3d6ec67 jno 0x3d6ecb0', '0x3d6ecb8 call 0x45514d0', '0x3d6eceb call 0x3c6d3d0', '0x3d6ecfa call 0x3c6d260', '0x4230433 jno 0x42304b8', '45514d0 488b4f18 mov rcx, qword ptr [rdi + 0x18]', '45514d4 4885c9 test rcx, rcx', '45514d7 7429 je 0x4551502', '45514d9 488b37 mov rsi, qword ptr [rdi]', '45514dc 488b7f10 mov rdi, qword ptr [rdi + 0x10]', '45514e0 31c0 xor eax, eax', '45514e2 4839f7 cmp rdi, rsi', '45514e5 4889f2 mov rdx, rsi', '45514e8 480f42d0 cmovb rdx, rax', '45514ec 4829fa sub rdx, rdi', '45514ef 4801f2 add rdx, rsi', '45514f2 4839ca cmp rdx, rcx', '45514f5 722b jb 0x4551522', '45514f7 4883f901 cmp rcx, 1', '45514fb 750d jne 0x455150a', '45514fd 31d2 xor edx, edx', '45514ff 31c0 xor eax, eax', '4551501 c3 ret', '4551502 b801000000 mov eax, 1', '4551507 31d2 xor edx, edx', '4551509 c3 ret', '455150a 31c0 xor eax, eax', '455150c 31d2 xor edx, edx', '455150e 6690 nop', '4551510 4889ce mov rsi, rcx', '4551513 48d1ee shr rsi, 1', '4551516 4801f2 add rdx, rsi', '4551519 4829f1 sub rcx, rsi', '455151c 4883f901 cmp rcx, 1', '4551520 77ee ja 0x4551510', '4551522 c3 ret', '3d6ecb0 be01000000 mov esi, 1', '3d6ecb5 4889ef mov rdi, rbp', '3d6ecb8 e813287e00 call 0x45514d0', '3d6ecbd a801 test al, 1', '3d6ecbf 7551 jne 0x3d6ed12', '3d6ecc1 4989d6 mov r14, rdx', '3d6ecc4 483b5518 cmp rdx, qword ptr [rbp + 0x18]', '3d6ecc8 7348 jae 0x3d6ed12', '3d6ecca 4c037510 add r14, qword ptr [rbp + 0x10]', '3d6ecce 4d39fe cmp r14, r15', '3d6ecd1 b800000000 mov eax, 0', '3d6ecd6 490f43c7 cmovae rax, r15', '3d6ecda 4929c6 sub r14, rax', '3d6ecdd 49c1e606 shl r14, 6', '3d6ece1 4c037508 add r14, qword ptr [rbp + 8]', '3d6ece5 4c89ef mov rdi, r13', '3d6ece8 4c89f6 mov rsi, r14', '3d6eceb e8e0e6efff call 0x3c6d3d0', '3d6ecf0 4983c620 add r14, 0x20', '3d6ecf4 4c89e7 mov rdi, r12', '3d6ecf7 4c89f6 mov rsi, r14', '3d6ecfa e861e5efff call 0x3c6d260', '42304b8 488b7a18 mov rdi, qword ptr [rdx + 0x18]', '42304bc 4885ff test rdi, rdi', '42304bf 744b je 0x423050c', '42304c1 4c8b4210 mov r8, qword ptr [rdx + 0x10]', '42304c5 31c9 xor ecx, ecx', '42304c7 4939f0 cmp r8, rsi', '42304ca 480f43ce cmovae rcx, rsi', '42304ce 4c29c1 sub rcx, r8', '42304d1 4801f1 add rcx, rsi', '42304d4 4839f9 cmp rcx, rdi', '42304d7 7229 jb 0x4230502', '42304d9 31c9 xor ecx, ecx', '42304db 4883ff01 cmp rdi, 1', '42304df 7421 je 0x4230502', '42304e1 4989f8 mov r8, rdi', '42304e4 6666662e0f1f840000000000 nop word ptr cs:[rax + rax]', '42304f0 4d89c1 mov r9, r8', '42304f3 49d1e9 shr r9, 1', '42304f6 4c01c9 add rcx, r9', '42304f9 4d29c8 sub r8, r9', '42304fc 4983f801 cmp r8, 1', '4230500 77ee ja 0x42304f0', '4230502 4839f9 cmp rcx, rdi', '4230505 7210 jb 0x4230517', '4230507 e9bd010000 jmp 0x42306c9', '423050c 31c9 xor ecx, ecx', '423050e 4839f9 cmp rcx, rdi', '4230511 0f83b2010000 jae 0x42306c9', '4230517 48034a10 add rcx, qword ptr [rdx + 0x10]', '423051b 31ff xor edi, edi', '423051d 4839f1 cmp rcx, rsi', '4230520 480f43fe cmovae rdi, rsi', '4230524 4829f9 sub rcx, rdi', '4230527 48c1e106 shl rcx, 6', '423052b 48034a08 add rcx, qword ptr [rdx + 8]', 'rustc 1.95.0 (59807616e 2026-04-14)', 'fp_bounded_offset 83 raw equal, no relocations', 'row_offset 83 raw equal, no relocations', 'rejected corrupt 0x45514f5 jb -> jbe: row_offset raw mismatch', '   Compiling node115-first-party-byte-census v0.1.0 (/var/tmp/hl115/part-foundation-50/tree/src/node115-first-party-byte-census)', '    Finished `release` profile [optimized] target(s) in 1.60s', '     Running unittests src/lib.rs (work/tmp7c_1slcg/release/deps/node115_first_party_byte_census-a8ebadb2887608b2)', '', 'running 4 tests', 'test tests::enum_visitors_accept_exact_variants_and_reject_unknown ... ok', 'test tests::leaf_helpers_match_target_semantics ... ok', 'test tests::wave2_dispatch_and_config_enum_visitors_accept_and_reject ... ok', 'test tests::wave3_enums_fields_assets_and_expecting_work ... ok', '', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/ring_pair.rs (work/tmp7c_1slcg/release/deps/ring_pair-0e296a49a18abaf1)', '', 'running 1 test', 'test nested_ring_addresses ... ring cases=11969 disagree_with_back=4960', 'ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '   Doc-tests node115_first_party_byte_census', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


if not __debug__:
    raise RuntimeError("assertions required")
root = Path(__file__).resolve().parents[3]
os.chdir(root)
crate = Path("src/node115-first-party-byte-census")
binary = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(binary.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-001 #3906 #115", digest, "capstone", cs.__version__)
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def window(elf, addr, size):
    offsets = list(elf.address_offsets(addr, size))
    assert len(offsets) == 1
    elf.stream.seek(offsets[0])
    data = elf.stream.read(size)
    assert len(data) == size
    return data


def graph(elf, fde, start, end):
    # #115 uses signed PC-relative 32-bit initial_location in these FDEs.
    _, cie, rel, size = struct.unpack("<IIiI", window(elf, fde, 16))
    assert fde + 4 - cie in (0xca6ed8, 0x103d604)
    assert (fde + 8 + rel, size) == (start, end - start)
    data = window(elf, start, size)
    pending = [start]
    seen = {}
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        assert start <= pc < end, hex(pc)
        op = next(decoder.disasm(data[pc-start:pc-start+15], pc, 1))
        seen[pc] = op
        if op.group(cs.CS_GRP_JUMP):
            assert op.operands[0].type == cs.CS_OP_IMM
            pending.append(op.operands[0].imm)
        if pc + op.size == end and op.mnemonic == "call":
            print("terminal call", hex(pc), op.op_str)
            continue
        if op.mnemonic not in ("jmp", "ret", "ud2", "int3"):
            pending.append(pc + op.size)
    print(f"FDE {fde:#x} [{start:#x},{end:#x}) ordinary flow instructions={len(seen)}")
    return seen


def show(g, start, end, expected):
    buf = bytearray()
    while start < end:
        ins = g[start]
        print(f"{start:x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}".rstrip())
        buf.extend(ins.bytes)
        start += ins.size
    assert start == end and hashlib.sha256(buf).hexdigest() == expected
    return bytes(buf)


with binary.open("rb") as stream:
    elf = ELFFile(stream)
    leaf = graph(elf, 0xecfb5c, 0x45514d0, 0x4551523)
    caller = graph(elf, 0x126017c, 0x3d6e9d0, 0x3d6edcd)
    inline = graph(elf, 0xe8cf50, 0x4230410, 0x42306ea)
    for pc, dest in [(0x3d6ec67, 0x3d6ecb0), (0x3d6ecb8, 0x45514d0),
                     (0x3d6eceb, 0x3c6d3d0), (0x3d6ecfa, 0x3c6d260),
                     (0x4230433, 0x42304b8)]:
        op = (caller if pc in caller else inline)[pc]
        assert op.mnemonic == ("jno" if pc in (0x3d6ec67, 0x4230433) else "call")
        assert op.operands[0].imm == dest
        print(hex(pc), op.mnemonic, hex(dest))
    target = show(leaf, 0x45514d0, 0x4551523,
                  "00bc78a91f54a791f2a241c7673c49ffbba6874ef36928bb474faa0f94add03b")
    show(caller, 0x3d6ecb0, 0x3d6ecff,
         "7604c30e6b1b939ba39310e952997fc28f24344ed5c071df357079bff0ec0326")
    show(inline, 0x42304b8, 0x423052f,
         "0717c8e0b106931fba290e4bb61dd0e8668b5bbd59a03a191d19e0125d3e2c81")


def compare(path, name, reference):
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        sym, = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                if name in s.name and s["st_info"]["type"] == "STT_FUNC"]
        section = elf.get_section(sym["st_shndx"])
        assert not any(s["sh_type"] in ("SHT_RELA", "SHT_REL") and
                       s["sh_info"] == sym["st_shndx"] for s in elf.iter_sections())
        pos = sym["st_value"]
        body = section.data()[pos:pos+sym["st_size"]]
        if body != reference:
            raise ValueError(name + " raw mismatch")
        print(name, len(body), "raw equal, no relocations")


with tempfile.TemporaryDirectory(dir="work") as tmp:
    out = Path(tmp).resolve()
    rust = ["rustc", "+1.95.0"]
    subprocess.run(rust + ["--version"], check=True)
    flags = rust + ["--edition=2021", "--crate-type=rlib", "-Copt-level=3",
                    "-Coverflow-checks=yes", "--emit=obj,link", "--out-dir", str(out)]
    name = "node115_first_party_byte_census"
    subprocess.run(flags + ["--crate-name", name, crate / "src/lib.rs"], check=True)
    subprocess.run(flags + ["--extern", f"{name}={out}/lib{name}.rlib",
                            crate / "tests/ring_pair.rs"], check=True)
    compare(out / (name + ".o"), "fp_bounded_offset", target)
    compare(out / "ring_pair.o", "row_offset", target)
    corrupt = bytearray(target)
    assert corrupt[0x25] == 0x72
    corrupt[0x25] = 0x76  # jb -> jbe would accept index == len
    try:
        compare(out / "ring_pair.o", "row_offset", corrupt)
    except ValueError as exc:
        assert str(exc) == "row_offset raw mismatch"
        print("rejected corrupt 0x45514f5 jb -> jbe:", exc)
    else:
        raise AssertionError("accepted changed branch")
    subprocess.run(["cargo", "+1.95.0", "test", "--release", "--offline", "--locked",
                    "--manifest-path", crate / "Cargo.toml", "--", "--nocapture"],
                   check=True, env=dict(os.environ, CARGO_BUILD_JOBS="2",
                                        CARGO_TARGET_DIR=str(out), RUST_TEST_THREADS="1"))
