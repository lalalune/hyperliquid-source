"""RE-001 #3906: static facts of node #115 0x57d2200 (load a watched file or fall back to a default).

Reads artifacts/node/115/hl-node (never executes it), decodes the complete .eh_frame range and checks
each fact that src/node115-base TrackedFile::load_or_default relies on. Prints static.log.
  python3 -B verify.py            print the trace
  python3 -B verify.py --check    also require equality with the committed static.log
"""
from __future__ import annotations

import hashlib, io, struct, sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/fde_extents.py').exists())
sys.path.insert(0, str(ROOT / 'tools'))
import fde_extents  # noqa: E402

EXPECTED_OFFLINE_LOG_EXACT = ['$ sha256sum artifacts/node/115/hl-node', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', '$ rustc +1.95.0 --version', 'rustc 1.95.0 (59807616e 2026-04-14)', '$ python3 -B research/work-items/RE-001-node115-foundation-file-tracker-default/verify.py --check | tail -2', 'ok   0xf6401a is the chrono date 1970-01-01', 'check: static.log reproduces', '$ cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml --test file_load_or_default --test file_mod_time', 'test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '$ cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml --lib file_mod_time_tracker::', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 75 filtered out; finished in 0.00s', '$ bash research/work-items/RE-001-node115-foundation-file-tracker-default/controls.sh: mutation controls (each edit applied alone to src/node115-base/src/file_mod_time_tracker.rs, then restored)', '== unmodified', 'test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'exit 0', '== M1 existence instead of a regular-file test', 'test result: FAILED. 6 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'exit 101', '== M2 load error not retained', 'test result: FAILED. 6 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'exit 101', '== M3 create flag inverted', 'test result: FAILED. 3 passed; 4 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'exit 101', '== M4 diagnostic not limited', 'test result: FAILED. 6 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'exit 101', ' src/node115-base/src/file_mod_time_tracker.rs | 38 +++++++++++++++++++++++++++', ' 1 file changed, 38 insertions(+)', "$ FT_TARGET_DIR=<fresh> python3 -B research/work-items/RE-001-node115-foundation-file-tracker-default/compare.py | grep 'node .* B'   (two fresh target dirs, identical output)", '0x57d25e0..0x57d27c8 node 488 B 110 insns | ours _ZN4base21file_mod_time_tracker14load_ip_config17h2de5280b02a8d02bE 488 B 110 insns | differing normalized lines 0 (node 0, ours 0)', '0x57d2200..0x57d25d4 node 980 B 210 insns | ours _ZN4base7default15load_or_default17hdbb3ca986d4e81a4E 965 B 207 insns | differing normalized lines 139 (node 71, ours 68)']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


NODE_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x57d2200, 0x57d25d4
data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
out = []


def need(ok, msg):
    if not ok:
        raise SystemExit('FAIL: ' + msg)
    out.append('ok   ' + msg)


need(hashlib.sha256(data).hexdigest() == NODE_SHA, 'node #115 sha256 ' + NODE_SHA)
elf = ELFFile(io.BytesIO(data))
secs = [(s['sh_addr'], s['sh_size'], s['sh_offset'], s['sh_type']) for s in elf.iter_sections()]
rel = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
       if r['r_info_type'] == 8}


def read(va, n):
    for a, z, o, t in secs:
        if t != 'SHT_NOBITS' and a and a <= va and va + n <= a + z:
            return data[o + va - a:o + va - a + n]
    raise KeyError(hex(va))


def location(va):
    n, line, col = struct.unpack('<QII', read(va + 8, 16))
    return read(rel[va], n).decode(), line, col


_c, fdes = fde_extents.eh_frame_records(data, fde_extents.sections(data))
ends = {f['start']: f['end'] for f in fdes}
need(ends.get(START) == END, 'complete FDE range 0x57d2200..0x57d25d4 (980 B)')
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ins = {x.address: x for x in md.disasm(read(START, END - START), START)}
need(sum(x.size for x in ins.values()) == END - START, 'linear decode covers the range (%d instructions)' % len(ins))


def at(va, text):
    x = ins.get(va)
    got = '' if x is None else (x.mnemonic + ' ' + x.op_str)
    need(got == text, '%#x: %s' % (va, text))
    return x


def rip(va):
    x = ins[va]
    return x.address + x.size + x.disp


def got(va, target, name):
    slot = rip(va)
    need(rel.get(slot) == target, '%#x calls GOT %#x -> %#x (%s)' % (va, slot, target, name))


out.append('-- entry: spec by reference in rsi, chain byte by reference in rdx, caller Location in rcx')
at(0x57d2211, 'mov r12, rcx')
at(0x57d221d, 'movzx r13d, byte ptr [rsi + 0x18]')
got(0x57d2232, 0x1500d20, 'regular-file test, registered node115-fp-storage-checkpoint-1500d20')
at(0x57d223a, 'je 0x57d2270')
out.append('-- no regular file: default value, build-mode force on both create routes, write only with create')
at(0x57d2270, 'movzx eax, byte ptr [rbp]')
need(rip(0x57d22ae) == 0x64f01d8, '0x57d22ae loads the build-mode Once state 0x64f01d8')
at(0x57d22b4, 'test r13b, r13b')
at(0x57d22b7, 'je 0x57d2303')
for va, back in ((0x57d250e, 0x57d22c1), (0x57d254b, 0x57d230b)):
    got(va, 0x5c87d50, 'Once::call')
    at(va + 6, 'jmp %#x' % back)
need(rip(0x57d24f8) == 0x63fe250 and rip(0x57d2535) == 0x63fe250, 'both forces pass the Once closure vtable 0x63fe250')
at(0x57d22d1, 'call 0x50df110')
need(ins[0x57d22c1].op_str == 'rdi, [rsp + 0x30]' and ins[0x57d22ce].op_str == 'rcx, r12',
     'writer gets &value and the caller Location')
at(0x57d22d9, 'je 0x57d230b')
need(read(rip(0x57d22df), 0x2b) == b'called `Result::unwrap()` on an `Err` value', 'unwrap message (0x2b B)')
at(0x57d22f5, 'mov r8, r12')
got(0x57d22f8, 0x1680c30, 'core::result::unwrap_failed at the caller Location')
out.append('-- regular file: clone path, direct loader call, Err tag 2')
at(0x57d223f, 'je 0x57d237e')
at(0x57d2392, 'call 0x57d25e0')
at(0x57d2397, 'cmp dword ptr [rsp + 0x88], 2')
at(0x57d24a6, 'mov edx, 0x90')
out.append('-- load error: one limited diagnostic, then the default value with the error kept')
tmpl, piece = read(rip(0x57d23e0), 51), b'could not load file, using default value. Error: '
need(tmpl == bytes([len(piece)]) + piece + b'\xc0', 'inner template 0x43dc01: %d-byte piece %r, then one argument (0xc0)' % (len(piece), piece.decode()))
need(location(rip(0x57d2415)) == ('base/src/file_mod_time_tracker.rs', 119, 17), 'Location 0x64b0c00 = file_mod_time_tracker.rs:119:17')
need(rip(0x57d2402) == 0x582a220, 'outer argument formatter 0x582a220')
got(0x57d2424, 0x150b310, 'critical-message report')
lim = {x.address: x for x in md.disasm(read(0x582a220, 0x78), 0x582a220)}
need(lim[0x582a229].op_str == 'qword ptr [rsp + 0x10], 0x2710', '0x582a220 limits the whole message to 10,000 bytes')
need(read(0x9365e2, 5) == b'[...]', '0x582a220 appends [...] when the limit is reached')
at(0x57d2498, 'mov qword ptr [rbx + 0x78], rcx')
out.append('-- both fallbacks: interval 5.0, gate unprimed, stamp at the epoch; no error on the missing route')
for va, text in ((0x57d2347, 'mov qword ptr [rbx + 0x80], 0xf6401a'), (0x57d2352, 'mov dword ptr [rbx + 0x88], 0'),
                 (0x57d235c, 'movabs rax, 0x4014000000000000'), (0x57d236a, 'mov dword ptr [rbx + 0x68], 0'),
                 (0x57d2371, 'mov qword ptr [rbx + 0x78], 0'), (0x57d243a, 'movabs rcx, 0x4014000000000000'),
                 (0x57d2448, 'mov dword ptr [rbx + 0x68], 0'), (0x57d2454, 'mov dword ptr [rbx + 0x88], 0'),
                 (0x57d245e, 'mov qword ptr [rbx + 0x80], 0xf6401a')):
    at(va, text)
need(struct.unpack('<d', struct.pack('<Q', 0x4014000000000000))[0] == 5.0, '0x4014000000000000 is f64 5.0')
need(0xf6401a >> 13 == 1970 and (0xf6401a >> 4) & 0x1ff == 1, '0xf6401a is the chrono date 1970-01-01')
text = '\n'.join(out) + '\n'
sys.stdout.write(text)
if '--check' in sys.argv:
    need((HERE / 'static.log').read_text() == text, 'static.log reproduces')
    print('check: static.log reproduces')
