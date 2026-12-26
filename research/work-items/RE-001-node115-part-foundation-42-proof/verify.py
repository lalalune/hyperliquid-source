"""Offline #115 ready-identity caller cleanup and unwind comparison."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/f42'
TARGET = ROOT / 'artifacts/node/115/hl-node'
HARNESS = HERE.parent / 'RE-001-i3906-foundation-core-logic-wave1/harness'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
if not __debug__:
    raise RuntimeError('assertions required')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build():
    project = WORK / 'harness'
    project.mkdir(parents=True, exist_ok=True)
    (project / 'src').mkdir(exist_ok=True)
    for name in ('Cargo.toml', 'src/main.rs'):
        shutil.copyfile(HARNESS / name, project / name)
        print(name, digest(project / name))
    shutil.copyfile(HERE / 'offline.lock', project / 'Cargo.lock')
    print('lock', digest(project / 'Cargo.lock'))
    env = dict(os.environ, CARGO_TARGET_DIR=str(WORK / 'build'),
               RUSTFLAGS='-C relocation-model=pie -C save-temps')
    result = subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked',
                             '--offline', '-j2'], cwd=project, env=env,
                            capture_output=True, text=True)
    (WORK / 'build.log').write_text(result.stderr)
    missing = sorted(set(re.findall(r'undefined symbol: (\w+)', result.stderr)))
    assert result.returncode == 101 and 'ext_is_held' in missing, result.stderr[-1500:]
    assert all(s.startswith(('ext_', 'EXT_')) for s in missing)
    print('expected unresolved link', result.returncode, *missing)
    obj, = (WORK / 'build/release/deps').glob('foundation_core_logic_wave1-*.foundation_core_logic_wave1.*.rcgu.o')
    assert obj.name in result.stderr
    return obj


def data(elf, section, addr, length):
    sec = elf.get_section_by_name(section)
    off = addr - sec['sh_addr']
    assert 0 <= off <= sec['sh_size'] - length
    elf.stream.seek(sec['sh_offset'] + off)
    return elf.stream.read(length)


def i32(buf, off):
    return struct.unpack_from('<i', buf, off)[0]


def fde(elf, addr, entry, size, table=None):
    raw = data(elf, '.eh_frame', addr, 21)
    cie = addr + 4 - i32(raw, 4)
    assert addr + 8 + i32(raw, 8) == entry and i32(raw, 12) == size
    header = data(elf, '.eh_frame', cie, 24)
    if table:
        assert header[8:17] == b'\x01zPLR\0\x01\x78\x10' and header[23] == 0x1b
        assert data(elf, '.eh_frame', cie+24, 1) == b'\x1b'
        assert raw[16] == 4 and addr + 17 + i32(raw, 17) == table
    else:
        assert header[8:17] == b'\x01zR\0\x01\x78\x10\x01\x1b' and raw[16] == 0
    print(f'FDE {addr:#x} CIE {cie:#x} [{entry:#x},{entry+size:#x})')
    return data(elf, '.eh_frame', addr, 4 + i32(raw, 0))


def decode(elf, entry, size):
    code = data(elf, '.text', entry, size)
    ins = list(MD.disasm(code, entry))
    labels = {i.address for i in ins}
    assert sum(i.size for i in ins) == size
    for i in ins:
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in labels
    return code, ins


def relocs(obj, name):
    sec = obj.get_section_by_name('.rela' + name)
    symtab = obj.get_section(sec['sh_link'])
    for r in sec.iter_relocations():
        sym = symtab.get_symbol(r['r_info_sym'])
        dest = sym.name or obj.get_section(sym['st_shndx']).name
        yield r['r_offset'], r['r_info_type'], r['r_addend'], dest


def compare_text(obj, name, target):
    own = obj.get_section_by_name(name).data()
    assert len(own) == len(target)
    mask = set()
    symbols = {}
    for off, kind, add, dest in relocs(obj, name):
        assert kind in (2, 4, 9) and add == -4 and off+4 <= len(own)
        mask.update(range(off, off+4))
        symbols[off] = dest
    diff = {i for i, (a, b) in enumerate(zip(own, target)) if a != b}
    assert diff <= mask
    print('text raw', len(own)-len(diff), '/', len(own), 'outside RELA', len(own)-len(mask))
    return symbols


def cleanup(table, ins, expected, entry):
    assert table[:4] == bytes.fromhex('ffff0115') and table[25:] == bytes(3)
    stream = iter(table[4:25])

    def uleb():
        first = next(stream)
        if first < 128:
            return first
        last = next(stream)
        assert 0 < last < 128
        return (first & 127) + 128 * last

    spans = []
    labels = {i.address-entry for i in ins}
    end = ins[-1].address + ins[-1].size - entry
    for _ in range(4):
        start, length, pad, action = (uleb() for _ in range(4))
        assert not action and start in labels and length > 0
        assert start == (spans[-1][1] if spans else 0x26)
        if pad and pad not in labels:
            raise ValueError('landing inside instruction')
        spans.append((start, start+length, pad))
    assert not list(stream) and spans[-1][1] == end
    calls = [i for i in ins if i.mnemonic == 'call']
    assert len(calls) == len(expected)
    for i, want in zip(calls, expected):
        pc = i.address + i.size - 1 - entry
        actual, = [pad for lo, hi, pad in spans if lo <= pc < hi]
        if actual != want:
            raise ValueError('wrong cleanup edge')
    return spans


def compare_unwind(obj, name, target_frame, table):
    text = '.text.' + name
    lsda = '.gcc_except_table.' + name
    offset, = [off for off, kind, add, dest in relocs(obj, '.eh_frame')
               if dest == text and kind == 2 and add == 0]
    assert (offset+9, 2, 0, lsda) in list(relocs(obj, '.eh_frame'))
    frame = obj.get_section_by_name('.eh_frame').data()[offset-8:offset+52]
    assert len(target_frame) == len(frame) == 60
    # CIE distance and two relocated pointers are layout-dependent.
    assert frame[:4] == target_frame[:4] and frame[12:17] == target_frame[12:17]
    assert frame[21:] == target_frame[21:]
    assert obj.get_section_by_name(lsda).data() == table
    print('CFI 39/39', frame[21:].hex(), 'LSDA 28/28', table.hex())


def destination(i):
    op = i.operands[0]
    if op.type == cs.CS_OP_IMM:
        return op.imm
    assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + op.mem.disp


def caller(elf, obj, n, entry, size, frame, lsda, init, track, drop, drop_frame, length):
    name = f'lazy_mutex_run_{n}str'
    native = fde(elf, frame, entry, size, lsda)
    code, ins = decode(elf, entry, size)
    symbols = compare_text(obj, '.text.' + name, code)
    table = data(elf, '.gcc_except_table', lsda, 28)
    compare_unwind(obj, name, native, table)
    pad = size - 19
    expected = [pad, pad] + [0]*n + [0, pad, 0, 0]
    spans = cleanup(table, ins, expected, entry)
    print('relative ranges (start,end,landing)', spans)
    calls = [i for i in ins if i.mnemonic == 'call']
    assert [destination(i) for i in calls] == [
        0x64dffe0, 0x64df4b8, *([0x64df4a0]*n), track, init, drop, 0x63f0a50]
    assert ins[-5].address == entry+pad
    assert [i.mnemonic for i in ins[-5:]] == ['mov', 'mov', 'call', 'mov', 'call']
    assert [i.op_str for i in ins[-5:] if i.mnemonic == 'mov'] == [
        'r14, rax', 'rdi, rbx', 'rdi, r14']
    names = [symbols[i.address-entry+i.size-4] for i in calls]
    roles = ['ext_is_held', '__eprint'] + ['_rjem_sdallocx']*n + [
        'tracking_', 'initialize', 'drop_in_place', '_Unwind_Resume']
    for i, symbol, role, landing in zip(calls, names, roles, expected):
        assert role in symbol
        print(f'{i.address:x} {i.mnemonic} {i.op_str} -> {destination(i):x} {role} cleanup={landing}')
    fde(elf, drop_frame, drop, length)
    body, cleanup_ins = decode(elf, drop, length)
    releases = compare_text(obj, names[-2], body)
    assert len(releases) == n and set(releases.values()) == {'_rjem_sdallocx'}
    for i in cleanup_ins:
        if i.mnemonic in ('call', 'jmp'):
            assert destination(i) == 0x64df4a0
            assert i.address-drop+i.size-4 in releases
            print(f'{i.address:x} {i.mnemonic} {i.op_str} -> 64df4a0')
    for delta, reason in [(1, 'landing inside instruction'), (3, 'wrong cleanup edge')]:
        corrupt = bytearray(table)
        corrupt[6] += delta
        try:
            cleanup(corrupt, ins, expected, entry)
        except ValueError as e:
            assert str(e) == reason
            print('rejected LSDA pad +', delta, reason)
        else:
            raise AssertionError('accepted corrupt LSDA')


EXPECTED_TESTS_EXACT = ['test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test scan_matches_target_rows ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s', 'test requires_exact_token_word_length_and_byte_match ... ok', 'test disabled_gate_short_circuits_and_counter_limit_refuses ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def tests_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_TESTS_EXACT else 'tests.txt'

EXPECTED_OFFLINE_EXACT = ['node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7 pyelftools 0.32', 'rustc 1.95.0 (59807616e 2026-04-14)', 'Cargo.toml 0de78fd129f032a57eb1f06b6509cfd06b09a1df1a4de90bbcc90829ee68fafc', 'src/main.rs 6a3ab07ecfab4cc506290953a9037066f7fa9b54facf9b9a1364a4b4e6365b2a', 'lock fe254682d4cddc7b07ed4960e709115ff0417c1d9be485519b4ffbe3f7021998', 'expected unresolved link 101 EXT_FLUSH_PERIOD ext_drop_failure ext_drop_pending ext_ensure_parent_dir ext_init_lock_id ext_is_held ext_make_a ext_make_b ext_sign_a ext_sign_b ext_wallet_op ext_with_tracking_a ext_with_tracking_b', "RELATIVE [('0x64dffe0', '0x154cd10'), ('0x64df4b8', '0x5c9b900'), ('0x64df4a0', '0x635de30')]", 'FDE 0xcb5f24 CIE 0xca6ed8 [0x154cd10,0x154ce3b)', 'probe 0x154cd1e cmp byte ptr [rdi + 0x20], 1', 'FDE 0x1046ca4 CIE 0x103d604 [0x14c2a40,0x14c2b4c)', 'text raw 226 / 268 outside RELA 220', 'CFI 39/39 420e10420e18410e20440e800183048e038f0202dd0e20410e18420e10420e08410e8001000000 LSDA 28/28 ffff01152631f901005795010000ec0108f90100f401180000000000', 'relative ranges (start,end,landing) [(38, 87, 249), (87, 236, 0), (236, 244, 249), (244, 268, 0)]', '14c2a69 call qword ptr [rip + 0x501d571] -> 64dffe0 ext_is_held cleanup=249', '14c2a91 call qword ptr [rip + 0x501ca21] -> 64df4b8 __eprint cleanup=249', '14c2aa5 call qword ptr [rip + 0x501c9f5] -> 64df4a0 _rjem_sdallocx cleanup=0', '14c2aba call qword ptr [rip + 0x501c9e0] -> 64df4a0 _rjem_sdallocx cleanup=0', '14c2ad1 call qword ptr [rip + 0x501c9c9] -> 64df4a0 _rjem_sdallocx cleanup=0', '14c2b1d call 0x154c2c0 -> 154c2c0 tracking_ cleanup=0', '14c2b2f call 0x15d3214 -> 15d3214 initialize cleanup=249', '14c2b3f call 0x14c5640 -> 14c5640 drop_in_place cleanup=0', '14c2b47 call 0x63f0a50 -> 63f0a50 _Unwind_Resume cleanup=0', 'FDE 0xcadefc CIE 0xca6ed8 [0x14c5640,0x14c5685)', 'text raw 57 / 69 outside RELA 57', '14c5652 call qword ptr [rip + 0x5019e48] -> 64df4a0', '14c5667 call qword ptr [rip + 0x5019e33] -> 64df4a0', '14c567d jmp qword ptr [rip + 0x5019e1d] -> 64df4a0', 'rejected LSDA pad + 1 landing inside instruction', 'rejected LSDA pad + 3 wrong cleanup edge', 'FDE 0x1046ce0 CIE 0x103d604 [0x14c2b50,0x14c2c47)', 'text raw 208 / 247 outside RELA 203', 'CFI 39/39 420e10420e18410e20440e800183048e038f0202c80e20410e18420e10420e08410e8001000000 LSDA 28/28 ffff01152631e401005780010000d70108e40100df01180000000000', 'relative ranges (start,end,landing) [(38, 87, 228), (87, 215, 0), (215, 223, 228), (223, 247, 0)]', '14c2b79 call qword ptr [rip + 0x501d461] -> 64dffe0 ext_is_held cleanup=228', '14c2ba1 call qword ptr [rip + 0x501c911] -> 64df4b8 __eprint cleanup=228', '14c2bb5 call qword ptr [rip + 0x501c8e5] -> 64df4a0 _rjem_sdallocx cleanup=0', '14c2bcc call qword ptr [rip + 0x501c8ce] -> 64df4a0 _rjem_sdallocx cleanup=0', '14c2c18 call 0x154c4e0 -> 154c4e0 tracking_ cleanup=0', '14c2c2a call 0x15d32ae -> 15d32ae initialize cleanup=228', '14c2c3a call 0x14c56b0 -> 14c56b0 drop_in_place cleanup=0', '14c2c42 call 0x63f0a50 -> 63f0a50 _Unwind_Resume cleanup=0', 'FDE 0xcadf30 CIE 0xca6ed8 [0x14c56b0,0x14c56e0)', 'text raw 40 / 48 outside RELA 40', '14c56c2 call qword ptr [rip + 0x5019dd8] -> 64df4a0', '14c56d8 jmp qword ptr [rip + 0x5019dc2] -> 64df4a0', 'rejected LSDA pad + 1 landing inside instruction', 'rejected LSDA pad + 3 wrong cleanup edge']

def offline_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_EXACT else 'offline.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if tests_exact_mismatch(open(_exact_dir / 'tests.txt').read().splitlines()):
        raise AssertionError('tests.txt exact mismatch')
    if offline_exact_mismatch(open(_exact_dir / 'offline.txt').read().splitlines()):
        raise AssertionError('offline.txt exact mismatch')
    assert digest(TARGET) == SHA
    print('node115', SHA, 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    objpath = build()
    with TARGET.open('rb') as t, objpath.open('rb') as o:
        elf, obj = ELFFile(t), ELFFile(o)
        assert obj['e_type'] == 'ET_REL'
        slots = {0x64dffe0: 0x154cd10, 0x64df4b8: 0x5c9b900, 0x64df4a0: 0x635de30}
        entries = struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
        matches = [(addr, info, add) for addr, info, add in entries if addr in slots]
        assert sorted(matches) == sorted((a, 8, v) for a, v in slots.items())
        print('RELATIVE', [(hex(a), hex(v)) for a, v in slots.items()])
        plt, = MD.disasm(data(elf, '.plt', 0x63f0a50, 6), 0x63f0a50)
        assert plt.mnemonic == 'jmp' and destination(plt) == 0x64ee178
        slot, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations()
                 if r['r_offset'] == destination(plt)]
        assert slot['r_info_type'] == 7
        assert elf.get_section_by_name('.dynsym').get_symbol(slot['r_info_sym']).name == '_Unwind_Resume'
        fde(elf, 0xcb5f24, 0x154cd10, 299)
        _, probe = decode(elf, 0x154cd10, 299)
        assert len(probe) == 80 and probe[7].op_str == 'byte ptr [rdi + 0x20], 1'
        print('probe', hex(probe[7].address), probe[7].mnemonic, probe[7].op_str)
        caller(elf, obj, 3, 0x14c2a40, 268, 0x1046ca4, 0x172b34,
               0x15d3214, 0x154c2c0, 0x14c5640, 0xcadefc, 69)
        caller(elf, obj, 2, 0x14c2b50, 247, 0x1046ce0, 0x172b50,
               0x15d32ae, 0x154c4e0, 0x14c56b0, 0xcadf30, 48)


if __name__ == '__main__':
    main()
