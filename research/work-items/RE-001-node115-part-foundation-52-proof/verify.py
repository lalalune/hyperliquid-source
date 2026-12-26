"""Offline RE-001 #3906. Run from the project root without Python -O."""
import hashlib
import struct
import subprocess
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

EXPECTED_REGRESSION_LOG_EXACT = ['Initial shared write helper (discarded)', '  source 351 target 369 relocation fields 26 non-relocation bytes equal 6 / 247', 'Initial cross-kind assertion after adding mask sweep (test fixture corrected)', "thread 'tracker_edges_replace_only_their_own_site' (345566) panicked at tests/tracker.rs:59:5:", 'assertion `left == right` failed', '  left: Some(Site { file: "l1/src/abci/hash_signature_tracker.rs", line: 107 })', ' right: Some(Site { file: "l1/src/abci/hash_signature_tracker.rs", line: 123 })', 'Restored recorder replay', 'bodies.bin 86a04ab4b669dad0496eb263dd8592728f78a45e1c0e73d7c0ec0871f51d11ad windows.json 57c61ab570d48408ee1e84b90519c63d6099cd42b8e23089748c4ec780dcd2da', '4 FDEs, 2004 target bytes; 0x4524e40 265/265, 0x4524c20 383/383, 0x3dd6300 649/649 and 0x3888780 363/363 non-relocation bytes equal; 86 relocation fields resolved']

def regression_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_REGRESSION_LOG_EXACT else 'regression.log'

EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #3906 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', 'fde 0x12aa518 [0x4524e40,0x4524fb1) 369 bytes', ' 4524e7e 0f1006 movups xmm0, xmmword ptr [rsi]', ' 4524e81 8b4610 mov eax, dword ptr [rsi + 0x10]', ' 4524ea2 e8599e7bff call 0x3cded00', 'fde 0x1137524 [0x27606d0,0x2760bbc) 1260 bytes', ' 0x276096b via 0x64e4ea8 -> 0x4524e40 K10 Location 0x643b2f0 hash_signature_tracker.rs:107:28', ' 2760947 4c8bb424f0000000 mov r14, qword ptr [rsp + 0xf0]', ' 276094f 4c89f0 mov rax, r14', ' 2760952 48f7d8 neg rax', ' 2760955 7031 jo 0x2760988', ' 2760957 488bac24f8000000 mov rbp, qword ptr [rsp + 0xf8]', ' 276095f 488d358aa9cd03 lea rsi, [rip + 0x3cda98a]', ' 2760966 bf0a000000 mov edi, 0xa', ' 276096b ff153745d803 call qword ptr [rip + 0x3d84537]', ' 2760971 4d85f6 test r14, r14', ' 2760974 7412 je 0x2760988', ' 0x2760b15 via 0x64e4ea8 -> 0x4524e40 K10 Location 0x643b308 hash_signature_tracker.rs:123:32', ' 2760a8a f30f6f842440010000 movdqu xmm0, xmmword ptr [rsp + 0x140]', ' 2760a93 660f7f8424b0000000 movdqa xmmword ptr [rsp + 0xb0], xmm0', ' 2760a9c f30f6f8c2430010000 movdqu xmm1, xmmword ptr [rsp + 0x130]', ' 2760ae3 660f748424a0010000 pcmpeqb xmm0, xmmword ptr [rsp + 0x1a0]', ' 2760aec 660f748c2490010000 pcmpeqb xmm1, xmmword ptr [rsp + 0x190]', ' 2760af5 0f29542460 movaps xmmword ptr [rsp + 0x60], xmm2', ' 2760afa 660fdbc8 pand xmm1, xmm0', ' 2760afe 660fd7c1 pmovmskb eax, xmm1', ' 2760b02 3dffff0000 cmp eax, 0xffff', ' 2760b07 7412 je 0x2760b1b', ' 2760b09 488d35f8a7cd03 lea rsi, [rip + 0x3cda7f8]', ' 2760b10 bf0a000000 mov edi, 0xa', ' 2760b15 ff158d43d803 call qword ptr [rip + 0x3d8438d]', 'fde 0x11375bc [0x2760bc0,0x27610ac) 1260 bytes', ' 0x2760e5b via 0x64e4ea8 -> 0x4524e40 K11 Location 0x643b2f0 hash_signature_tracker.rs:107:28', ' 0x2761005 via 0x64e4ea8 -> 0x4524e40 K11 Location 0x643b308 hash_signature_tracker.rs:123:32', 'fde 0x13b2998 [0x5afa7f0,0x5afadc3) 1491 bytes', ' 0x5afaa88 via 0x64e4ea8 -> 0x4524e40 K10 Location 0x64bc860 hash_signature_tracker.rs:107:28', ' 0x5afac37 via 0x64e4ea8 -> 0x4524e40 K10 Location 0x64bc878 hash_signature_tracker.rs:123:32', 'fde 0x13b2a44 [0x5afadd0,0x5afb3a3) 1491 bytes', ' 0x5afb068 via 0x64e4ea8 -> 0x4524e40 K11 Location 0x64bc860 hash_signature_tracker.rs:107:28', ' 0x5afb217 via 0x64e4ea8 -> 0x4524e40 K11 Location 0x64bc878 hash_signature_tracker.rs:123:32', '8 edges verified, 12 in-memory corruptions rejected (JO, kind, comparison mask)', 'rustc 1.95.0 (59807616e 2026-04-14)', 'warning: patch `autocfg v1.5.1 (/var/tmp/hl115/part-foundation-52/tree/src/node-runtime/vendor/autocfg-1.5.1)` was not used in the crate graph', 'help: Check that the patched package version and available features are compatible', '      with the dependency requirements. If the patch has a different version from', '      what is locked in the Cargo.lock file, run `cargo update` to use the new', '      version. This may also occur with an optional dependency that is not enabled.', '    Finished `release` profile [optimized] target(s) in 0.01s', '     Running unittests src/lib.rs (src/node115-overflow-event/target/release/deps/node115_overflow_event-24a57353da5f4a9f)', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/overflow_event.rs (src/node115-overflow-event/target/release/deps/overflow_event-1a15e99ad8b06619)', '', 'running 3 tests', 'test large_map_demotes_below_thirty_two ... ok', 'test recorder_keeps_latest_site_per_kind_until_reset ... ok', 'test small_map_promotes_at_sixty_four_new_keys ... ok', '', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/tracker.rs (src/node115-overflow-event/target/release/deps/tracker-9adcfbdb59fc6023)', '', 'running 1 test', 'test tracker_edges_replace_only_their_own_site ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', '', '   Doc-tests node115_overflow_event', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', 'verify.py exit=0']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if regression_log_exact_mismatch(open(_exact_dir / 'regression.log').read().splitlines()):
    raise AssertionError('regression.log exact mismatch')
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


if not __debug__:
    raise RuntimeError("assertions required")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
node = Path("artifacts/node/115/hl-node")
raw = node.read_bytes()
assert hashlib.sha256(raw).hexdigest() == digest
print("RE-001 #3906 node #115", digest, "capstone", cs.__version__)
with node.open("rb") as stream:
    elf = ELFFile(stream)
    assert elf["e_machine"] == "EM_X86_64"
    segments = [(s["p_vaddr"], s["p_filesz"], s["p_offset"])
                for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
    rel = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if t == 8}
    eh = elf.get_section_by_name(".eh_frame")


def read(a, n):
    off, = [o+a-v for v, size, o in segments if v <= a and a+n <= v+size]
    return raw[off:off+n]


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
slot = 0x64e4ea8
assert rel[slot] == 0x4524e40


def body(fde, start, size):
    assert eh["sh_addr"] <= fde < eh["sh_addr"] + eh["sh_size"]
    length, back, delta, extent = struct.unpack("<IIiI", read(fde, 16))
    assert length >= 12 and fde+4-back == 0x103d604
    assert (fde+8+delta, extent) == (start, size)
    code = read(start, size)
    ins = list(md.disasm(code, start))
    assert ins[-1].address + ins[-1].size == start+size
    print(f"fde {fde:#x} [{start:#x},{start+size:#x}) {size} bytes")
    return code, ins


def rip(i):
    op = i.operands[-1]
    assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + op.mem.disp


def show(i):
    print(f" {i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


_, recorder = body(0x12aa518, 0x4524e40, 369)
rec = {i.address: i for i in recorder}
for a, op in [(0x4524e7e, "movups xmm0, xmmword ptr [rsi]"),
              (0x4524e81, "mov eax, dword ptr [rsi + 0x10]"),
              (0x4524ea2, "call 0x3cded00")]:
    assert rec[a].mnemonic+" "+rec[a].op_str == op
    show(rec[a])


def check(code, start, kind, wide, verbose):
    ins = list(md.disasm(code, start))
    calls = [j for j, i in enumerate(ins) if i.mnemonic == "call"
             and i.op_str.startswith("qword ptr [rip") and rip(i) == slot]
    assert len(calls) == 2
    for j, line, col in zip(calls, (107, 123), (28, 32)):
        loc, tag, call = ins[j-2:j+1]
        assert loc.mnemonic == "lea" and loc.op_str.startswith("rsi, ")
        assert (tag.mnemonic, tag.op_str) == ("mov", f"edi, {kind:#x}"), "kind"
        a = rip(loc)
        n, ln, c = struct.unpack("<QII", read(a+8, 16))
        assert (read(rel[a], n), ln, c) == (b"l1/src/abci/hash_signature_tracker.rs", line, col)
        if line == 107:
            load, copy, neg, jump, ptr = ins[j-7:j-2]
            reg, off = ("rbx", 0x130) if wide else ("r14", 0xf0)
            assert load.mnemonic == "mov" and load.op_str == f"{reg}, qword ptr [rsp + {off:#x}]"
            assert copy.mnemonic == "mov" and copy.op_str == "rax, "+reg
            assert neg.mnemonic == "neg" and neg.op_str == "rax"
            assert ptr.mnemonic == "mov" and ptr.op_str.endswith(f"[rsp + {off+8:#x}]")
            test, zero, shift = ins[j+1:j+4]
            assert test.mnemonic == "test" and test.op_str == f"{reg}, {reg}"
            assert zero.mnemonic == "je" and zero.op_str == jump.op_str
            assert shift.mnemonic == "shl" and shift.op_str == f"{reg}, 5"
            assert jump.mnemonic == "jo" and jump.operands[0].imm == ins[j+8].address, "sentinel"
            assert ins[j+7].mnemonic == "call" and rel[rip(ins[j+7])] == 0x635de30
            window = ins[j-7:j+3]
        else:
            seq = ins[j-20:j-2]
            base = 0x170 if wide else 0x130
            assert [(i.mnemonic, i.op_str) for i in seq[0:4:2]] == [
                ("movdqu", f"xmm0, xmmword ptr [rsp + {base+16:#x}]"),
                ("movdqu", f"xmm1, xmmword ptr [rsp + {base:#x}]")]
            for i in seq[1:2] + seq[3:11]:
                assert i.mnemonic in ("movaps", "movups", "movdqa", "movdqu")
                assert not i.op_str.startswith(("xmm0,", "xmm1,"))
            assert [i.mnemonic+" "+i.op_str for i in seq[-7:]] == [
                "pcmpeqb xmm0, xmmword ptr [rsp + 0x1a0]",
                "pcmpeqb xmm1, xmmword ptr [rsp + 0x190]",
                "movaps xmmword ptr [rsp + 0x60], xmm2",
                "pand xmm1, xmm0", "pmovmskb eax, xmm1", "cmp eax, 0xffff",
                f"je {call.address+call.size:#x}"], "mask"
            window = seq[:3] + ins[j-9:j+1]
        if verbose:
            print(f" {call.address:#x} via {slot:#x} -> {rel[slot]:#x} K{kind} Location {a:#x} hash_signature_tracker.rs:{ln}:{c}")
            if start == 0x27606d0:
                for i in window:
                    show(i)
    return ins[calls[0]-4].address, ins[calls[0]-1].address+1, ins[calls[1]-4].address+1


for fde, start, size, kind in [
        (0x1137524, 0x27606d0, 1260, 10), (0x11375bc, 0x2760bc0, 1260, 11),
        (0x13b2998, 0x5afa7f0, 1491, 10), (0x13b2a44, 0x5afadd0, 1491, 11)]:
    code, _ = body(fde, start, size)
    offsets = check(code, start, kind, size == 1491, True)
    for addr, reason in zip(offsets, ("sentinel", "kind", "mask")):
        corrupt = bytearray(code)
        corrupt[addr-start] ^= 1
        try:
            check(bytes(corrupt), start, kind, size == 1491, False)
        except AssertionError as e:
            assert str(e) == reason, (addr, e)
        else:
            raise AssertionError("accepted mutation")
print("8 edges verified, 12 in-memory corruptions rejected (JO, kind, comparison mask)", flush=True)
subprocess.run(["rustc", "+1.95.0", "-V"], check=True)
subprocess.run(["cargo", "+1.95.0", "test", "--release", "--locked", "--offline", "-j2",
                "--manifest-path", "src/node115-overflow-event/Cargo.toml"], check=True)
