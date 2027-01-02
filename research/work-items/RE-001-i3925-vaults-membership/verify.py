"""Static #115 vault ledger edges and nonempty membership probes."""
import hashlib
import io
import itertools
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Assertions required")
HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / 'tools'))
import risk_position_update115 as cpu
from risk_position_update115 import RDI, RSI, RDX, RAX
from byte_progress import load_registry

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CREDIT, DEBIT = 0x4472ea0, 0x447db40
CMP, REPORT = 0x64dfb50, 0x64e4ea8
FLOOR = 0x3800000


def exercise(vm, n, byte, value, credit, start, delta, *, short=False):
    """Stop at the vacant B-tree insertion boundary. The hash row is occupied."""
    ctx, user, row, bucket, tree = [cpu.HEAP_BASE + i * 4096 for i in range(5)]
    mem = vm.memory
    mem.reset(0x6000)
    mem.put_bytes(ctx, bytes(4096))
    mem.write(ctx + 0x68, 8, row - 152)
    mem.write(ctx + 0x70, 8, 2)
    mem.write(bucket - 8, 8, 1)
    mem.put_bytes(row, bytes(152))
    mem.write(row + 0x20, 8, 3)
    mem.write(row + 0x48, 8, start)

    def key(v):
        return bytes([85] * byte + [v] + [85] * (19 - byte))

    selected = key(value)
    mem.put_bytes(user, selected)
    keys = list(range(12, n * 12 + 1, 12))
    # Ascending single insertions split on the seventh key at 12 and 19.
    nodes = [keys] if n <= 11 else [keys[6::7], keys[:6], keys[7:13], keys[14:]]
    mem.write(ctx + 0x128, 8, tree)
    mem.write(ctx + 0x130, 8, int(n > 11))
    mem.write(ctx + 0x138, 8, n)
    for i, values in enumerate(nodes):
        address = tree + i * 512
        mem.write(address + 0xe6, 2, len(values))
        mem.put_bytes(address + 8, b''.join(map(key, values)))
        if i:
            mem.write(tree + 0xe8 + 8 * (i - 1), 8, address)

    probes, inserts, reports = [], [], []

    def compare(m):
        if not (m.regs[RDX] == 20 and mem.bytes_at(m.regs[RDI], 20) == selected):
            raise AssertionError()
        other = mem.bytes_at(m.regs[RSI], 20)
        if not (other == key(other[byte]) and other[byte] in keys):
            raise AssertionError()
        probes.append(other[byte])
        size = 19 if short else 20
        left, right = selected[:size], other[:size]
        m.regs[RAX] = ((left > right) - (left < right)) & 0xffffffff

    def insert(m):
        p = m.regs[RSI]
        if not (mem.read(p, 8) == ctx + 0x128 and mem.bytes_at(p + 32, 20) == selected):
            raise AssertionError()
        if not (mem.read(p + 16, 8) == 0):
            raise AssertionError()
        leaf = 0 if n <= 11 else 1 + sum(x < value for x in nodes[0])
        if not (mem.read(p + 8, 8) == tree + leaf * 512):
            raise AssertionError()
        index = mem.read(p + 24, 8)
        if not (index == sum(x < value for x in nodes[leaf])):
            raise AssertionError()
        inserts.append((leaf, index))

    def report(m):
        if not (m.regs[RDI] == 0 and m.regs[RSI] == (0x648b9c0 if credit else 0x648ba50)):
            raise AssertionError()
        if not (mem.read(row + 72, 8) == start % (1 << 64)):
            raise AssertionError()
        if not (len(inserts) == (value not in keys)):
            raise AssertionError()
        reports.append(m.regs[RSI])

    vm.calls = {0x4717440: lambda m: m.regs.__setitem__(RAX, 0),
                0x3ee6740: lambda m: m.regs.__setitem__(RAX, bucket), 0x3708fc0: insert}
    vm.slots = {CMP: compare, 0x4524e40: report}
    vm.run(CREDIT if credit else DEBIT, {RDI: ctx, RSI: user, RDX: delta})
    if not (mem.read(row + 32, 8) == 3 and mem.read(ctx + 0x4a8, 8) == 0):
        raise AssertionError()
    result = int.from_bytes(mem.bytes_at(row + 72, 8), 'little', signed=True)
    return (result, len(reports), len(inserts), *probes)


def fixture(image):
    vm = cpu.Machine(image)
    vm.real = {0x4717ed0}
    vm.memory.statics.update({CMP: CMP, REPORT: 0x4524e40})
    hi = 2 ** 63 - 1
    cases = []
    for n in (1, 11, 19):
        for byte, value, credit in itertools.product((0, 10, 19), range(6, n * 12 + 7, 6), (0, 1)):
            for start, delta in [(7, 0), (0, hi), (hi if credit else -hi-1, 1)]:
                cases.append((n, byte, value, credit, start, delta))
    expected = [exercise(vm, *case) for case in cases]
    if not ({0x4473006, 0x447dca6, 0x44730a3, 0x447dd43, 0x4473267, 0x447df09} <= vm.seen):
        raise AssertionError()
    if not ({0x4473186, 0x447de26, 0x447321e, 0x447debe}.isdisjoint(vm.seen)):
        raise AssertionError()
    controls = [i for i, case in enumerate(cases) if case[1] == 19 and case[-1] == 0]
    changes = sum(expected[i] != exercise(vm, *cases[i], short=True) for i in controls)
    if not (changes == 124):
        raise AssertionError()
    print('19-byte comparator changed', changes, 'of', len(controls), 'last-byte zero cases')
    # Change only the interpreted credit ADD into a SUB. Avoid the overflow arm.
    if not (vm.read_code(0x44730bf, 3) == bytes.fromhex("48 01 d0")):
        raise AssertionError()
    mutant = cpu.Machine(image, patches={0x44730c0: 0x29})
    mutant.real = vm.real
    mutant.memory.statics.update(vm.memory.statics)
    controls = [i for i, case in enumerate(cases) if case[3] and case[-1] == hi]
    changes = sum(expected[i] != exercise(mutant, *cases[i]) for i in controls)
    if not (changes == len(controls) == 195):
        raise AssertionError()
    print('credit ADD to SUB changed', changes, 'of', len(controls), 'max-delta credits')
    return cases, expected


def build(cases):
    with tempfile.TemporaryDirectory() as tmp:
        cmd = ['cargo', '+1.95.0', 'build', '--locked', '--offline', '--release']
        print('clean build', *cmd, flush=True)
        subprocess.run(cmd, check=True, cwd=HERE, env=dict(os.environ, CARGO_HOME=tmp + '/home',
                       CARGO_TARGET_DIR=tmp), capture_output=False)
        probe = Path(tmp) / 'release/probe'
        data = ''.join(' '.join(map(str, row)) + '\n' for row in cases)
        output = subprocess.check_output([probe], text=True, input=data)
        return hashlib.sha256(probe.read_bytes()).hexdigest(), [
            tuple(map(int, row.split())) for row in output.splitlines()]


def check_membership(image):
    if not (image.exact_fde(CREDIT) == (CREDIT, 0x447329a)):
        raise AssertionError()
    if not (image.exact_fde(DEBIT) == (DEBIT, 0x447df3c)):
        raise AssertionError()
    if not (image.exact_fde(0x4717ed0) == (0x4717ed0, 0x4717fa2)):
        raise AssertionError()
    for slot, path, line in [(0x648b9c0, 'l1/src/qtys/mod.rs', 834),
                             (0x648ba50, 'l1/src/qtys/impl_ntl.rs', 70)]:
        if not (image.location(slot, image.relative()) == (path, line, 1)):
            raise AssertionError()
    cases, expected = fixture(image)
    first, actual = build(cases)
    if not ((first, actual) == build(cases)):
        raise AssertionError()
    for case, want, got in zip(cases, expected, actual, strict=True):
        if not (want == got):
            raise AssertionError((case, want, got))
    print('probe', first, 'equal across builds')
    print(len(cases), 'rows matched,', sum(r[2] for r in actual), 'vacant edges,',
          sum(r[1] for r in actual), 'overflows,', sum(len(r)-3 for r in actual), 'comparisons')
    rows = ['n byte value credit start delta | result reports inserted comparisons...']
    for case, result in zip(cases, expected):
        rows.append(' '.join(map(str, (*case, '|', *result))))
    return '\n'.join(rows) + '\n'


def calls(image):
    scope = json.loads((ROOT / 'research/work-items/RE-007-node115-vaults-closure/records.json').read_text())
    if not (scope['target_binary']['sha256'] == SHA):
        raise AssertionError()
    fdes = [(int(row['start'], 16), int(row['end'], 16))
            for row in scope['vaults_location_fdes'] + scope['vaults_business_fdes']
            if int(row['start'], 16) >= FLOOR]
    if not (len(set(fdes)) == len(fdes) == 13 and sum(b-a for a, b in fdes) == 28737):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(image.blob))
    symbols = elf.get_section_by_name('.dynsym')
    got = image.named['.got']
    rel = {slot: (typ, value, sym) for slot, typ, value, sym in image.relocations()
           if got['address'] <= slot < got['address'] + got['size']}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    rows = ['caller site bytes via load slot destination']
    sites = {}
    groups = {'direct': set(), 'got': set()}
    text = image.named['.text']
    for a, b in sorted(fdes):
        if not (image.exact_fde(a) == (a, b)):
            raise AssertionError()
        off = image.offset(a)
        end = a
        loads = {}
        for op in cs.disasm(image.blob[off:off+b-a], a):
            if not (end == op.address):
                raise AssertionError()
            end += op.size
            for reg in op.regs_access()[1]:
                loads.pop(reg, None)
            args = op.operands
            if (op.mnemonic == 'mov' and args[0].type == capstone.CS_OP_REG
                    and args[1].type == capstone.CS_OP_MEM and args[1].mem.base == capstone.x86.X86_REG_RIP):
                loads[args[0].reg] = (op.address, end + args[1].mem.disp)
            if op.mnemonic != 'call':
                continue
            load = slot = 0
            if op.bytes[0] == 0xe8:
                via, dest = 'direct', args[0].imm
            else:
                via = 'got'
                if args[0].type == capstone.CS_OP_REG:
                    load, slot = loads[args[0].reg]
                    if not (slot == CMP):
                        raise AssertionError()
                else:
                    if not (op.bytes[:2] == b'\xff\x15' and args[0].mem.base == capstone.x86.X86_REG_RIP):
                        raise AssertionError()
                    slot = end + args[0].mem.disp
                typ, dest, idx = rel[slot]
                if typ == 6:
                    if not (dest == 0):
                        raise AssertionError()
                    dest = symbols.get_symbol(idx).name
                    if not (dest == {CMP: 'memcmp', 0x64df508: 'memcpy'}[slot]):
                        raise AssertionError()
                else:
                    if not (typ == 8 and idx == 0):
                        raise AssertionError()
            if isinstance(dest, int) and dest >= FLOOR and dest != 0x63f0a50:
                extent = image.exact_fde(dest)
                if not (text['address'] <= dest < extent[1] <= text['address'] + text['size']):
                    raise AssertionError()
                groups[via].add(extent)
            sites[op.address] = (slot, dest)
            rows.append(f'{a:#x} {op.address:#x} {op.bytes.hex()} {via} {load:#x} {slot:#x} '
                        + (hex(dest) if isinstance(dest, int) else dest))
        if not (end == b):
            raise AssertionError()
    if not ({pc for pc, pair in sites.items() if pair == (0, CREDIT)} == {
        0x44aa43c, 0x44aa4c7, 0x44aa90c, 0x44aeddd, 0x44afeef, 0x44aff6a}):
        raise AssertionError()
    if not ({pc for pc, pair in sites.items() if pair == (0x64e7170, DEBIT)} == {
        0x44a9c51, 0x44aaa31, 0x44aed93, 0x44afbba}):
        raise AssertionError()
    if not (rel[REPORT] == (8, 0x4524e40, 0)):
        raise AssertionError()
    if not (len(sites) == 238 and len(groups['direct']) == 32 and len(groups['got']) == 13):
        raise AssertionError()
    print(len(sites), 'calls from 13 upper .text FDEs. Six credits and four debits.')
    windows = {(r['start'], r['end']) for r in load_registry(ROOT)['windows']
               if r['target'] == 'node115' and r.get('comparison_mode') != 'extent-mismatch'}
    union = groups['direct'] | groups['got']
    for label, extents in [*groups.items(), ('callees', union), ('with callers', union | set(fdes))]:
        gaps = extents - windows
        print(label, len(extents), sum(b-a for a, b in extents), 'bytes. Absent', len(gaps),
              sum(b-a for a, b in gaps), 'bytes', *(hex(a) for a,b in sorted(gaps)))
    return '\n'.join(rows) + '\n'


def main():
    print('RE-001-i3925-vaults-membership', SHA, 'capstone', capstone.__version__)
    image = cpu.load_image(expected=SHA)
    edges = calls(image)
    results = check_membership(image)
    for name, output in [('calls.txt', edges), ('cases.txt', results)]:
        path = HERE / name
        if sys.argv[1:] == ['--write']:
            path.write_text(output)
        if not (path.read_text() == output):
            raise AssertionError()
    print('Pinned sites and comparison results verified.')


if __name__ == '__main__':
    main()
