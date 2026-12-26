"""Static, uncredited comparison of #115 Entry::insert_entry; never run either ELF."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKETS = ROOT / 'research/work-items'
spec = importlib.util.spec_from_file_location('sequence_proof', PACKETS / 'RE-001-i3906-a-sequenced-entry/verify.py')
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)
Image, check, digest = shared.Image, shared.check, shared.digest
START, END = 0x2421010, 0x242120b
TREE, DROP, RING = 0x26de9a0, 0x2437680, 0x24bd3b0
MESSAGE, LOCATION, SLOT = 0x5ee15f, 0x642faf0, 0x64df770
RESUME = 0x63f0a50
FIELDS = [(107, 4), (313, 4), (417, 4), (464, 2), (471, 2), (482, 9), (495, 4), (503, 4)]
DEST = [TREE, DROP, RING, MESSAGE, LOCATION, SLOT, DROP, RESUME]
SHARD = 'research/byte-windows/foundation-a-entry-replacement.json'
ID = 'node115-foundation-a-entry-replacement-2421010'
SYMBOL = 'entry_probe::entry_insert::<impl entry_probe::l1_map::Entry<K,V>>::insert_entry'


def refs(code, pc, fields):
    return [shared.destination(code, pc, i) for i, _ in fields]


def frame(image, pc):
    f = image.fdes[pc]
    size = int.from_bytes(image.read(f['fde'], 4, '.eh_frame'), 'little') + 4
    cie_size = int.from_bytes(image.read(f['cie'], 4, '.eh_frame'), 'little') + 4
    header = image.read(f['lsda'], 4, '.gcc_except_table')
    check(header[:3] == b'\xff\xff\x01' and header[3] < 128, 'LSDA header')
    return dict(fde=image.read(f['fde'], size, '.eh_frame').hex(),
                cie=image.read(f['cie'], cie_size, '.eh_frame').hex(),
                lsda=image.read(f['lsda'], 4 + header[3], '.gcc_except_table').hex())


def target_info(node):
    code = node.body(START)
    check(node.fdes[START]['end'] == END and END < 0x4000000, 'target extent')
    check(refs(code, START, FIELDS) == DEST, 'target references')
    shared.check_data(node, MESSAGE, LOCATION, SLOT, shared.PANIC)
    # The hit path copies out all 112 bytes before storing the incoming value.
    # The final store precedes the only hit-path destructor call.
    for offset, expected in [(0xb9, '0f104060'), (0xf6, '410f1007'),
                             (0x121, '410f104750'), (0x12a, 'f3410f6f4760'),
                             (0x130, 'f30f7f4060'), (0x138, 'e8'),
                             (0x1eb, '4c89ff')]:
        data = bytes.fromhex(expected)
        check(code[offset:offset+len(data)] == data, 'replacement ordering')
    # Only plain/optional byte buffers and a vector of 24-byte byte buffers
    # are freed by this particular value drop. Allocation is not invoked.
    drop_fields = [(28, 9), (49, 9), (75, 9), (99, 9), (175, 9)]
    drop = node.body(DROP)
    free_slots = refs(drop, DROP, drop_fields)
    check(free_slots == [0x64df4a0] * 5, 'value drop deallocator')
    check(node.relative[0x64df4a0] == 0x635de30, 'sdallocx slot')
    caller = node.read(0x2c4b7f0, 29, '.text')
    check(caller[24] == 0xe8 and shared.destination(caller, 0x2c4b7f0, 25) == START, 'caller edge')
    check(node.fdes[0x2c47660]['end'] == 0x2c4d2e9, 'caller FDE')
    return dict(caller=dict(start=0x2c47660, end=0x2c4d2e9, call=0x2c4b808, argument_setup_sha256=digest(caller)),
                target_body_sha256=digest(code), target_destinations=DEST,
                target_unwind=frame(node, START),
                callee_sha256={hex(a): digest(node.body(a)) for a in (TREE, DROP, RING, shared.PANIC)},
                target_data={'message': 'Out of bounds access', 'location': [shared.PATH, 64, 17],
                             'expect_failed': shared.PANIC, 'sdallocx': 0x635de30})


def source_image(path):
    image = Image(path)
    image.names = {int(parts[0], 16): parts[3] for line in
                   subprocess.check_output(['nm', '-SC', path], text=True).splitlines()
                   if len(parts := line.split(maxsplit=3)) == 4}
    return image


def verify_node(node, body, record):
    check((record['start'], record['end']) == (START, END), 'extent')
    check(record['comparison_mode'] == 'extent-mismatch', 'must remain uncredited')
    check(record['source_length'] == len(body) and len(body) != END - START, 'source extent')
    check(record['source_sha256'] == digest(body), 'source hash')
    for k, v in target_info(node).items():
        check(record[k] == v, k)
    check(refs(body, record['source_va'], record['source_fields']) == record['source_destinations'], 'source references')
    check('relocations' not in record and 'comparison' not in record, 'no aligned-byte credit')


def build():
    version = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    check(version == 'rustc 1.95.0 (59807616e 2026-04-14)', 'compiler')
    print(version, flush=True)
    work = ROOT / 'work/foundation-a/entry-replacement'
    work.mkdir(parents=True, exist_ok=True)
    for name in ('Cargo.toml', 'Cargo.lock', 'main.rs'):
        shutil.copy(HERE / name, work / name)
    code = (shared.BASE / 'entry_insert.rs').read_text()
    (work / 'entry_insert.rs').write_text(code.replace('    pub fn insert_entry', '    #[inline(never)]\n    pub fn insert_entry'))
    path = work / shared.PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = (PACKETS / 'RE-001-node115-foundation-l1map-insert-calls/src/l1_map/entry.rs').read_bytes()
    check(digest(entry) == '191503544d42525302d37d2820749a38573755af22a6c5cce854c2417823a0db', 'entry projection')
    path.write_bytes(entry)
    target = ROOT / 'work/foundation-a/foundation-a-sequenced-target'
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_PROFILE_RELEASE_CODEGEN_UNITS='16')
    command = ['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release', '-j4',
               '--target', 'x86_64-unknown-linux-gnu', '--', '-C', 'link-arg=-Wl,--emit-relocs']
    bodies = []
    for run in (1, 2):
        (work / 'main.rs').touch()
        subprocess.run(command, cwd=work, env=env, check=True)
        image = source_image(target / 'x86_64-unknown-linux-gnu/release/entry-probe')
        pc, = [a for a, name in image.names.items() if name == SYMBOL]
        bodies.append(image.body(pc))
        print(f'build {run}: complete compiler FDE {len(bodies[-1])} B, sha256 {digest(bodies[-1])}', flush=True)
    check(bodies[0] == bodies[1], 'independent rebuilds differ')
    return image, pc, bodies[-1]


EXPECTED_CALLER_EXCERPT_EXACT = [' 2c4b76a:\t48 8d 7c 24 70       \tlea    rdi,[rsp+0x70]', ' 2c4b76f:\te8 ec d2 04 00       \tcall   2c98a60 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x30af9d0>', ' 2c4b774:\t66 bb f0 00          \tmov    bx,0xf0', ' 2c4b778:\te9 94 00 00 00       \tjmp    2c4b811 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x30fcc1f>', ' 2c4b77d:\t0f 10 84 24 d0 00 00 \tmovups xmm0,XMMWORD PTR [rsp+0xd0]', ' 2c4b784:\t00 ', ' 2c4b785:\t0f 29 84 24 50 01 00 \tmovaps XMMWORD PTR [rsp+0x150],xmm0', ' 2c4b78c:\t00 ', ' 2c4b78d:\t0f 10 84 24 c0 00 00 \tmovups xmm0,XMMWORD PTR [rsp+0xc0]', ' 2c4b794:\t00 ', ' 2c4b795:\t0f 29 84 24 40 01 00 \tmovaps XMMWORD PTR [rsp+0x140],xmm0', ' 2c4b79c:\t00 ', ' 2c4b79d:\t0f 10 84 24 b0 00 00 \tmovups xmm0,XMMWORD PTR [rsp+0xb0]', ' 2c4b7a4:\t00 ', ' 2c4b7a5:\t0f 29 84 24 30 01 00 \tmovaps XMMWORD PTR [rsp+0x130],xmm0', ' 2c4b7ac:\t00 ', ' 2c4b7ad:\tf3 0f 6f 44 24 70    \tmovdqu xmm0,XMMWORD PTR [rsp+0x70]', ' 2c4b7b3:\tf3 0f 6f 8c 24 80 00 \tmovdqu xmm1,XMMWORD PTR [rsp+0x80]', ' 2c4b7ba:\t00 00 ', ' 2c4b7bc:\tf3 0f 6f 94 24 90 00 \tmovdqu xmm2,XMMWORD PTR [rsp+0x90]', ' 2c4b7c3:\t00 00 ', ' 2c4b7c5:\t0f 10 9c 24 a0 00 00 \tmovups xmm3,XMMWORD PTR [rsp+0xa0]', ' 2c4b7cc:\t00 ', ' 2c4b7cd:\t0f 29 9c 24 20 01 00 \tmovaps XMMWORD PTR [rsp+0x120],xmm3', ' 2c4b7d4:\t00 ', ' 2c4b7d5:\t66 0f 7f 94 24 10 01 \tmovdqa XMMWORD PTR [rsp+0x110],xmm2', ' 2c4b7dc:\t00 00 ', ' 2c4b7de:\t66 0f 7f 8c 24 00 01 \tmovdqa XMMWORD PTR [rsp+0x100],xmm1', ' 2c4b7e5:\t00 00 ', ' 2c4b7e7:\t66 0f 7f 84 24 f0 00 \tmovdqa XMMWORD PTR [rsp+0xf0],xmm0', ' 2c4b7ee:\t00 00 ', ' 2c4b7f0:\t48 8d bc 24 00 02 00 \tlea    rdi,[rsp+0x200]', ' 2c4b7f7:\t00 ', ' 2c4b7f8:\t48 8d b4 24 90 01 00 \tlea    rsi,[rsp+0x190]', ' 2c4b7ff:\t00 ', ' 2c4b800:\t48 8d 94 24 f0 00 00 \tlea    rdx,[rsp+0xf0]', ' 2c4b807:\t00 ', ' 2c4b808:\te8 03 58 7d ff       \tcall   2421010 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3927420>', ' 2c4b80d:\t66 bb a2 01          \tmov    bx,0x1a2', ' 2c4b811:\t66 49 0f 6e c7       \tmovq   xmm0,r15', ' 2c4b816:\t66 0f c6 05 b1 92 80 \tshufpd xmm0,XMMWORD PTR [rip+0xfffffffffd8092b1],0x2        # 454ad0 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x58f3960>', ' 2c4b81d:\tfd 02 ', ' 2c4b81f:\t66 0f 29 44 24 50    \tmovapd XMMWORD PTR [rsp+0x50],xmm0', ' 2c4b825:\t41 be 2c 00 00 00    \tmov    r14d,0x2c', ' 2c4b82b:\te9 16 ee ff ff       \tjmp    2c4a646 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x30fddea>']

def caller_excerpt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CALLER_EXCERPT_EXACT else 'caller-excerpt.asm'

EXPECTED_SOURCE_EXACT = ['', 'work/foundation-a/foundation-a-sequenced-target/x86_64-unknown-linux-gnu/release/entry-probe:     file format elf64-x86-64', '', '', 'Disassembly of section .text:', '', '000000000002ce60 <_ZN11entry_probe12entry_insert57_$LT$impl$u20$entry_probe..l1_map..Entry$LT$K$C$V$GT$$GT$12insert_entry17hfb97f51b7b0bf710E>:', '   2ce60:\t55                   \tpush   rbp', '   2ce61:\t41 57                \tpush   r15', '   2ce63:\t41 56                \tpush   r14', '   2ce65:\t41 55                \tpush   r13', '   2ce67:\t41 54                \tpush   r12', '   2ce69:\t53                   \tpush   rbx', '   2ce6a:\t48 83 ec 78          \tsub    rsp,0x78', '   2ce6e:\t49 89 d6             \tmov    r14,rdx', '   2ce71:\t48 89 fb             \tmov    rbx,rdi', '   2ce74:\t48 8b 6e 08          \tmov    rbp,QWORD PTR [rsi+0x8]', '   2ce78:\t4c 8b 66 10          \tmov    r12,QWORD PTR [rsi+0x10]', '   2ce7c:\t4c 8b 7e 18          \tmov    r15,QWORD PTR [rsi+0x18]', '   2ce80:\t4c 8b 6e 20          \tmov    r13,QWORD PTR [rsi+0x20]', '   2ce84:\t83 3e 01             \tcmp    DWORD PTR [rsi],0x1', '   2ce87:\t75 0e                \tjne    2ce97 <_ZN11entry_probe12entry_insert57_$LT$impl$u20$entry_probe..l1_map..Entry$LT$K$C$V$GT$$GT$12insert_entry17hfb97f51b7b0bf710E+0x37>', '   2ce89:\t48 85 ed             \ttest   rbp,rbp', '   2ce8c:\t74 41                \tje     2cecf <_ZN11entry_probe12entry_insert57_$LT$impl$u20$entry_probe..l1_map..Entry$LT$K$C$V$GT$$GT$12insert_entry17hfb97f51b7b0bf710E+0x6f>', '   2ce8e:\t49 6b c7 70          \timul   rax,r15,0x70', '   2ce92:\t48 01 e8             \tadd    rax,rbp', '   2ce95:\teb 6b                \tjmp    2cf02 <_ZN11entry_probe12entry_insert57_$LT$impl$u20$entry_probe..l1_map..Entry$LT$K$C$V$GT$$GT$12insert_entry17hfb97f51b7b0bf710E+0xa2>', '   2ce97:\t48 85 ed             \ttest   rbp,rbp', '   2ce9a:\t0f 84 f5 00 00 00    \tje     2cf95 <_ZN11entry_probe12entry_insert57_$LT$impl$u20$entry_probe..l1_map..Entry$LT$K$C$V$GT$$GT$12insert_entry17hfb97f51b7b0bf710E+0x135>', '   2cea0:\t48 8b 46 28          \tmov    rax,QWORD PTR [rsi+0x28]', '   2cea4:\t48 89 2c 24          \tmov    QWORD PTR [rsp],rbp', '   2cea8:\t4c 89 64 24 08       \tmov    QWORD PTR [rsp+0x8],r12', '   2cead:\t4c 89 7c 24 10       \tmov    QWORD PTR [rsp+0x10],r15', '   2ceb2:\t4c 89 6c 24 18       \tmov    QWORD PTR [rsp+0x18],r13', '   2ceb7:\t48 89 44 24 20       \tmov    QWORD PTR [rsp+0x20],rax', '   2cebc:\t48 89 e6             \tmov    rsi,rsp', '   2cebf:\t48 89 df             \tmov    rdi,rbx', '   2cec2:\t4c 89 f2             \tmov    rdx,r14', '   2cec5:\te8 b6 fd ff ff       \tcall   2cc80 <_ZN5alloc11collections5btree3map5entry28VacantEntry$LT$K$C$V$C$A$GT$12insert_entry17h69c28191fa6fb025E>', '   2ceca:\te9 2c 01 00 00       \tjmp    2cffb <_ZN11entry_probe12entry_insert57_$LT$impl$u20$entry_probe..l1_map..Entry$LT$K$C$V$GT$$GT$12insert_entry17hfb97f51b7b0bf710E+0x19b>', '   2cecf:\t4d 3b 7c 24 18       \tcmp    r15,QWORD PTR [r12+0x18]', '   2ced4:\t0f 83 33 01 00 00    \tjae    2d00d <_ZN11entry_probe12entry_insert57_$LT$impl$u20$entry_probe..l1_map..Entry$LT$K$C$V$GT$$GT$12insert_entry17hfb97f51b7b0bf710E+0x1ad>', '   2ceda:\t49 8b 44 24 10       \tmov    rax,QWORD PTR [r12+0x10]', '   2cedf:\t4c 01 f8             \tadd    rax,r15', '   2cee2:\t49 8b 0c 24          \tmov    rcx,QWORD PTR [r12]', '   2cee6:\t31 d2                \txor    edx,edx', '   2cee8:\t48 39 c8             \tcmp    rax,rcx', '   2ceeb:\t48 0f 43 d1          \tcmovae rdx,rcx', '   2ceef:\t49 8b 4c 24 08       \tmov    rcx,QWORD PTR [r12+0x8]', '   2cef4:\t48 29 d0             \tsub    rax,rdx', '   2cef7:\t48 6b c0 78          \timul   rax,rax,0x78', '   2cefb:\t48 01 c8             \tadd    rax,rcx', '   2cefe:\t48 83 c0 08          \tadd    rax,0x8', '   2cf02:\t0f 10 40 60          \tmovups xmm0,XMMWORD PTR [rax+0x60]', '   2cf06:\t0f 29 44 24 60       \tmovaps XMMWORD PTR [rsp+0x60],xmm0', '   2cf0b:\t0f 10 40 50          \tmovups xmm0,XMMWORD PTR [rax+0x50]', '   2cf0f:\t0f 29 44 24 50       \tmovaps XMMWORD PTR [rsp+0x50],xmm0', '   2cf14:\t0f 10 40 40          \tmovups xmm0,XMMWORD PTR [rax+0x40]', '   2cf18:\t0f 29 44 24 40       \tmovaps XMMWORD PTR [rsp+0x40],xmm0', '   2cf1d:\t0f 10 00             \tmovups xmm0,XMMWORD PTR [rax]', '   2cf20:\t0f 10 48 10          \tmovups xmm1,XMMWORD PTR [rax+0x10]', '   2cf24:\t0f 10 50 20          \tmovups xmm2,XMMWORD PTR [rax+0x20]', '   2cf28:\t0f 10 58 30          \tmovups xmm3,XMMWORD PTR [rax+0x30]', '   2cf2c:\t0f 29 5c 24 30       \tmovaps XMMWORD PTR [rsp+0x30],xmm3', '   2cf31:\t0f 29 54 24 20       \tmovaps XMMWORD PTR [rsp+0x20],xmm2', '   2cf36:\t0f 29 4c 24 10       \tmovaps XMMWORD PTR [rsp+0x10],xmm1', '   2cf3b:\t0f 29 04 24          \tmovaps XMMWORD PTR [rsp],xmm0', '   2cf3f:\t41 0f 10 06          \tmovups xmm0,XMMWORD PTR [r14]', '   2cf43:\t41 0f 10 4e 10       \tmovups xmm1,XMMWORD PTR [r14+0x10]', '   2cf48:\t41 0f 10 56 20       \tmovups xmm2,XMMWORD PTR [r14+0x20]', '   2cf4d:\t41 0f 10 5e 30       \tmovups xmm3,XMMWORD PTR [r14+0x30]', '   2cf52:\t0f 11 00             \tmovups XMMWORD PTR [rax],xmm0', '   2cf55:\t0f 11 48 10          \tmovups XMMWORD PTR [rax+0x10],xmm1', '   2cf59:\t0f 11 50 20          \tmovups XMMWORD PTR [rax+0x20],xmm2', '   2cf5d:\t0f 11 58 30          \tmovups XMMWORD PTR [rax+0x30],xmm3', '   2cf61:\t41 0f 10 46 40       \tmovups xmm0,XMMWORD PTR [r14+0x40]', '   2cf66:\t0f 11 40 40          \tmovups XMMWORD PTR [rax+0x40],xmm0', '   2cf6a:\t41 0f 10 46 50       \tmovups xmm0,XMMWORD PTR [r14+0x50]', '   2cf6f:\t0f 11 40 50          \tmovups XMMWORD PTR [rax+0x50],xmm0', '   2cf73:\t41 0f 10 46 60       \tmovups xmm0,XMMWORD PTR [r14+0x60]', '   2cf78:\t0f 11 40 60          \tmovups XMMWORD PTR [rax+0x60],xmm0', '   2cf7c:\t48 89 e7             \tmov    rdi,rsp', '   2cf7f:\te8 bc 00 00 00       \tcall   2d040 <_ZN4core3ptr185drop_in_place$LT$$LP$alloc..string..String$C$alloc..string..String$C$core..option..Option$LT$alloc..string..String$GT$$C$alloc..vec..Vec$LT$alloc..string..String$GT$$C$u64$C$u64$RP$$GT$17hb1b7f0138798614cE>', '   2cf84:\t48 89 2b             \tmov    QWORD PTR [rbx],rbp', '   2cf87:\t4c 89 63 08          \tmov    QWORD PTR [rbx+0x8],r12', '   2cf8b:\t4c 89 7b 10          \tmov    QWORD PTR [rbx+0x10],r15', '   2cf8f:\t4c 89 6b 18          \tmov    QWORD PTR [rbx+0x18],r13', '   2cf93:\teb 66                \tjmp    2cffb <_ZN11entry_probe12entry_insert57_$LT$impl$u20$entry_probe..l1_map..Entry$LT$K$C$V$GT$$GT$12insert_entry17hfb97f51b7b0bf710E+0x19b>', '   2cf95:\t4c 89 2c 24          \tmov    QWORD PTR [rsp],r13', '   2cf99:\t41 0f 10 06          \tmovups xmm0,XMMWORD PTR [r14]', '   2cf9d:\t41 0f 10 4e 10       \tmovups xmm1,XMMWORD PTR [r14+0x10]', '   2cfa2:\t41 0f 10 56 20       \tmovups xmm2,XMMWORD PTR [r14+0x20]', '   2cfa7:\t41 0f 10 5e 30       \tmovups xmm3,XMMWORD PTR [r14+0x30]', '   2cfac:\t0f 11 44 24 08       \tmovups XMMWORD PTR [rsp+0x8],xmm0', '   2cfb1:\t0f 11 4c 24 18       \tmovups XMMWORD PTR [rsp+0x18],xmm1', '   2cfb6:\t0f 11 54 24 28       \tmovups XMMWORD PTR [rsp+0x28],xmm2', '   2cfbb:\t0f 11 5c 24 38       \tmovups XMMWORD PTR [rsp+0x38],xmm3', '   2cfc0:\t41 0f 10 46 40       \tmovups xmm0,XMMWORD PTR [r14+0x40]', '   2cfc5:\t0f 11 44 24 48       \tmovups XMMWORD PTR [rsp+0x48],xmm0', '   2cfca:\t41 0f 10 46 50       \tmovups xmm0,XMMWORD PTR [r14+0x50]', '   2cfcf:\t0f 11 44 24 58       \tmovups XMMWORD PTR [rsp+0x58],xmm0', '   2cfd4:\t41 0f 10 46 60       \tmovups xmm0,XMMWORD PTR [r14+0x60]', '   2cfd9:\t0f 11 44 24 68       \tmovups XMMWORD PTR [rsp+0x68],xmm0', '   2cfde:\t48 89 e2             \tmov    rdx,rsp', '   2cfe1:\t4c 89 e7             \tmov    rdi,r12', '   2cfe4:\t4c 89 fe             \tmov    rsi,r15', '   2cfe7:\te8 a4 f5 ff ff       \tcall   2c590 <_ZN5alloc11collections9vec_deque21VecDeque$LT$T$C$A$GT$10insert_mut17hd604abc91b4d53a9E>', '   2cfec:\t4c 89 63 08          \tmov    QWORD PTR [rbx+0x8],r12', '   2cff0:\t4c 89 7b 10          \tmov    QWORD PTR [rbx+0x10],r15', '   2cff4:\t48 c7 03 00 00 00 00 \tmov    QWORD PTR [rbx],0x0', '   2cffb:\t48 89 d8             \tmov    rax,rbx', '   2cffe:\t48 83 c4 78          \tadd    rsp,0x78', '   2d002:\t5b                   \tpop    rbx', '   2d003:\t41 5c                \tpop    r12', '   2d005:\t41 5d                \tpop    r13', '   2d007:\t41 5e                \tpop    r14', '   2d009:\t41 5f                \tpop    r15', '   2d00b:\t5d                   \tpop    rbp', '   2d00c:\tc3                   \tret', '   2d00d:\t48 8d 3d f4 f9 fe ff \tlea    rdi,[rip+0xfffffffffffef9f4]        # 1ca08 <anon.79cdc5cba50273abfbc3d2de2ad3c174.0.llvm.972332061224336070+0x13>', '   2d014:\t48 8d 15 bd 56 08 00 \tlea    rdx,[rip+0x856bd]        # b26d8 <anon.79cdc5cba50273abfbc3d2de2ad3c174.2.llvm.972332061224336070+0x18>', '   2d01b:\tbe 14 00 00 00       \tmov    esi,0x14', '   2d020:\tff 15 82 be 08 00    \tcall   QWORD PTR [rip+0x8be82]        # b8ea8 <_DYNAMIC+0x348>', '   2d026:\t0f 0b                \tud2', '   2d028:\t48 89 c3             \tmov    rbx,rax', '   2d02b:\t4c 89 f7             \tmov    rdi,r14', '   2d02e:\te8 0d 00 00 00       \tcall   2d040 <_ZN4core3ptr185drop_in_place$LT$$LP$alloc..string..String$C$alloc..string..String$C$core..option..Option$LT$alloc..string..String$GT$$C$alloc..vec..Vec$LT$alloc..string..String$GT$$C$u64$C$u64$RP$$GT$17hb1b7f0138798614cE>', '   2d033:\t48 89 df             \tmov    rdi,rbx', '   2d036:\te8 15 36 08 00       \tcall   b0650 <_Unwind_Resume@plt>']

def source_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_SOURCE_EXACT else 'source.asm'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if caller_excerpt_exact_mismatch(open(_exact_dir / 'caller-excerpt.asm').read().splitlines()):
        raise AssertionError('caller-excerpt.asm exact mismatch')
    if source_exact_mismatch(open(_exact_dir / 'source.asm').read().splitlines()):
        raise AssertionError('source.asm exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--static', action='store_true')
    args = ap.parse_args()
    node = Image(ROOT / 'artifacts/node/115/hl-node', True)
    if args.static:
        record, = json.loads((HERE / 'records.json').read_text())['records']
        verify_node(node, (HERE / 'body.bin').read_bytes(), record)
        print('target, source, full extents, operands, data and unwind pins pass; candidate UNMATCHED')
        return
    image, pc, body = build()
    fields = image.fields(pc)
    destinations = refs(body, pc, fields)
    names = [image.names.get(a, '') for a in destinations]
    check(names[0].endswith(shared.BT) and names[2].endswith(shared.DQ), 'collection symbols')
    check(names[1].startswith('core::ptr::drop_in_place<') and names[1] == names[6], 'same drop symbol')
    panic, = [a for a, s in image.names.items() if s == shared.EXPECT]
    shared.check_data(image, *destinations[3:6], panic)
    helper_records = []
    for target, source in [(TREE, destinations[0]), (DROP, destinations[1]), (RING, destinations[2])]:
        a, b = image.body(source), node.body(target)
        masks = shared.masks(image.fields(source))
        helper_records.append(dict(target_va=target, source_va=source, source_symbol=image.names[source],
                                   target_length=len(b), source_length=len(a), source_sha256=digest(a),
                                   fields=image.fields(source),
                                   shape_agrees=(len(a)==len(b) and shared.compare(a,b,masks)['relocation_qualified'])))
    record = dict(start=START, end=END, comparison_mode='extent-mismatch', source_va=pc,
                  source_length=len(body), source_sha256=digest(body), source_fields=fields,
                  source_destinations=destinations, source_symbols=names, source_unwind=frame(image, pc),
                  helper_observations=helper_records, **target_info(node))
    verify_node(node, body, record)
    doc = dict(target_sha256=shared.SHA, component='foundation', total_function_windows=None,
               identity=False, credited_windows=0, records=[record])
    for name, data in [('body.bin', body), ('records.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        else:
            check((HERE / name).read_bytes() == data, name + ' differs')
    print(f'#115 {shared.SHA}: 507 target bytes versus {len(body)} source bytes; zero credit')
    print('No target executable or compiler probe executed; no operands placed.')


if __name__ == '__main__':
    main()
