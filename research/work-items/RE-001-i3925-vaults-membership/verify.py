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
        assert m.regs[RDX] == 20 and mem.bytes_at(m.regs[RDI], 20) == selected
        other = mem.bytes_at(m.regs[RSI], 20)
        assert other == key(other[byte]) and other[byte] in keys
        probes.append(other[byte])
        size = 19 if short else 20
        left, right = selected[:size], other[:size]
        m.regs[RAX] = ((left > right) - (left < right)) & 0xffffffff

    def insert(m):
        p = m.regs[RSI]
        assert mem.read(p, 8) == ctx + 0x128 and mem.bytes_at(p + 32, 20) == selected
        assert mem.read(p + 16, 8) == 0
        leaf = 0 if n <= 11 else 1 + sum(x < value for x in nodes[0])
        assert mem.read(p + 8, 8) == tree + leaf * 512
        index = mem.read(p + 24, 8)
        assert index == sum(x < value for x in nodes[leaf])
        inserts.append((leaf, index))

    def report(m):
        assert m.regs[RDI] == 0 and m.regs[RSI] == (0x648b9c0 if credit else 0x648ba50)
        assert mem.read(row + 72, 8) == start % (1 << 64)
        assert len(inserts) == (value not in keys)
        reports.append(m.regs[RSI])

    vm.calls = {0x4717440: lambda m: m.regs.__setitem__(RAX, 0),
                0x3ee6740: lambda m: m.regs.__setitem__(RAX, bucket), 0x3708fc0: insert}
    vm.slots = {CMP: compare, 0x4524e40: report}
    vm.run(CREDIT if credit else DEBIT, {RDI: ctx, RSI: user, RDX: delta})
    assert mem.read(row + 32, 8) == 3 and mem.read(ctx + 0x4a8, 8) == 0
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
    assert {0x4473006, 0x447dca6, 0x44730a3, 0x447dd43, 0x4473267, 0x447df09} <= vm.seen
    assert {0x4473186, 0x447de26, 0x447321e, 0x447debe}.isdisjoint(vm.seen)
    controls = [i for i, case in enumerate(cases) if case[1] == 19 and case[-1] == 0]
    changes = sum(expected[i] != exercise(vm, *cases[i], short=True) for i in controls)
    assert changes == 124
    print('19-byte comparator changed', changes, 'of', len(controls), 'last-byte zero cases')
    # Change only the interpreted credit ADD into a SUB. Avoid the overflow arm.
    assert vm.read_code(0x44730bf, 3) == bytes.fromhex("48 01 d0")
    mutant = cpu.Machine(image, patches={0x44730c0: 0x29})
    mutant.real = vm.real
    mutant.memory.statics.update(vm.memory.statics)
    controls = [i for i, case in enumerate(cases) if case[3] and case[-1] == hi]
    changes = sum(expected[i] != exercise(mutant, *cases[i]) for i in controls)
    assert changes == len(controls) == 195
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
    assert image.exact_fde(CREDIT) == (CREDIT, 0x447329a)
    assert image.exact_fde(DEBIT) == (DEBIT, 0x447df3c)
    assert image.exact_fde(0x4717ed0) == (0x4717ed0, 0x4717fa2)
    for slot, path, line in [(0x648b9c0, 'l1/src/qtys/mod.rs', 834),
                             (0x648ba50, 'l1/src/qtys/impl_ntl.rs', 70)]:
        assert image.location(slot, image.relative()) == (path, line, 1)
    cases, expected = fixture(image)
    first, actual = build(cases)
    assert (first, actual) == build(cases)
    for case, want, got in zip(cases, expected, actual, strict=True):
        assert want == got, (case, want, got)
    print('probe', first, 'equal across builds')
    print(len(cases), 'rows matched,', sum(r[2] for r in actual), 'vacant edges,',
          sum(r[1] for r in actual), 'overflows,', sum(len(r)-3 for r in actual), 'comparisons')
    rows = ['n byte value credit start delta | result reports inserted comparisons...']
    for case, result in zip(cases, expected):
        rows.append(' '.join(map(str, (*case, '|', *result))))
    return '\n'.join(rows) + '\n'


def calls(image):
    scope = json.loads((ROOT / 'research/work-items/RE-007-node115-vaults-closure/records.json').read_text())
    assert scope['target_binary']['sha256'] == SHA
    fdes = [(int(row['start'], 16), int(row['end'], 16))
            for row in scope['vaults_location_fdes'] + scope['vaults_business_fdes']
            if int(row['start'], 16) >= FLOOR]
    assert len(set(fdes)) == len(fdes) == 13 and sum(b-a for a, b in fdes) == 28737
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
        assert image.exact_fde(a) == (a, b)
        off = image.offset(a)
        end = a
        loads = {}
        for op in cs.disasm(image.blob[off:off+b-a], a):
            assert end == op.address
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
                    assert slot == CMP
                else:
                    assert op.bytes[:2] == b'\xff\x15' and args[0].mem.base == capstone.x86.X86_REG_RIP
                    slot = end + args[0].mem.disp
                typ, dest, idx = rel[slot]
                if typ == 6:
                    assert dest == 0
                    dest = symbols.get_symbol(idx).name
                    assert dest == {CMP: 'memcmp', 0x64df508: 'memcpy'}[slot]
                else:
                    assert typ == 8 and idx == 0
            if isinstance(dest, int) and dest >= FLOOR and dest != 0x63f0a50:
                extent = image.exact_fde(dest)
                assert text['address'] <= dest < extent[1] <= text['address'] + text['size']
                groups[via].add(extent)
            sites[op.address] = (slot, dest)
            rows.append(f'{a:#x} {op.address:#x} {op.bytes.hex()} {via} {load:#x} {slot:#x} '
                        + (hex(dest) if isinstance(dest, int) else dest))
        assert end == b
    assert {pc for pc, pair in sites.items() if pair == (0, CREDIT)} == {
        0x44aa43c, 0x44aa4c7, 0x44aa90c, 0x44aeddd, 0x44afeef, 0x44aff6a}
    assert {pc for pc, pair in sites.items() if pair == (0x64e7170, DEBIT)} == {
        0x44a9c51, 0x44aaa31, 0x44aed93, 0x44afbba}
    assert rel[REPORT] == (8, 0x4524e40, 0)
    assert len(sites) == 238 and len(groups['direct']) == 32 and len(groups['got']) == 13
    print(len(sites), 'calls from 13 upper .text FDEs. Six credits and four debits.')
    windows = {(r['start'], r['end']) for r in load_registry(ROOT)['windows']
               if r['target'] == 'node115' and r.get('comparison_mode') != 'extent-mismatch'}
    union = groups['direct'] | groups['got']
    for label, extents in [*groups.items(), ('callees', union), ('with callers', union | set(fdes))]:
        gaps = extents - windows
        print(label, len(extents), sum(b-a for a, b in extents), 'bytes. Absent', len(gaps),
              sum(b-a for a, b in gaps), 'bytes', *(hex(a) for a,b in sorted(gaps)))
    return '\n'.join(rows) + '\n'


EXPECTED_OFFLINE_LOG_EXACT = ['$ rustc +1.95.0 -vV', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', '$ python3 -B research/work-items/RE-001-i3925-vaults-membership/verify.py', 'RE-001-i3925-vaults-membership a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', '238 calls from 13 upper .text FDEs. Six credits and four debits.', 'direct 32 17898 bytes. Absent 3 4227 bytes 0x42320d0 0x4472ea0 0x44ad9e0', 'got 13 11388 bytes. Absent 2 3789 bytes 0x447db40 0x44ae810', 'callees 45 29286 bytes. Absent 5 8016 bytes 0x42320d0 0x4472ea0 0x447db40 0x44ad9e0 0x44ae810', 'with callers 53 48402 bytes. Absent 9 23385 bytes 0x42320d0 0x4472ea0 0x447db40 0x44a97b0 0x44ab4a0 0x44ad030 0x44ad9e0 0x44ae810 0x44af2f0', '19-byte comparator changed 124 of 130 last-byte zero cases', 'credit ADD to SUB changed 195 of 195 max-delta credits', 'clean build cargo +1.95.0 build --locked --offline --release', 'clean build cargo +1.95.0 build --locked --offline --release', 'probe 3c00949781519c05e1d367f5e3a0321fe0f779be9f408f8ec9b3f854158b5ee4 equal across builds', '1170 rows matched, 612 vacant edges, 390 overflows, 6138 comparisons', 'Pinned sites and comparison results verified.', '$ cargo +1.95.0 test --offline --locked --manifest-path src/node115-vault-weight-update/Cargo.toml', '', 'running 18 tests', 'test admitted_record_effects_require_nonnegative_delta ... ok', 'test amount::address_row_offsets_and_shortcuts ... ok', 'test amount::base_fallback_starts_at_zero_without_rows ... ok', 'test amount::held_fallback_is_empty ... ok', 'test amount::third_tests::first_hit_initializes_shared_fallback ... ok', 'test amount::address_hash_uses_both_index_seeds ... ok', 'test amount::third_tests::initial_value_layout_and_absent_zero_key ... ok', 'test prepass_effects_precede_snapshot_but_aggregate_is_discarded ... ok', 'test amount::reserve_entry_layout ... ok', 'test returning_diagnostic_preserves_original_operands ... ok', 'test prepass_skips_nonpositive_delta_and_gates_children ... ok', 'test same_base_row_saturates_before_credit ... ok', 'test tests::minimum_numerator_is_inclusive_and_infinite_quotient_is_zeroed ... ok', 'test tests::exceptional_numerators_and_zero_denominator_become_positive_zero ... ok', 'test tests::stop_paths_do_not_mutate ... ok', 'test tests::snapshot_seed_and_writeback_preserve_old_metadata ... ok', 'test tests::vacancy_has_repeated_seed_and_snapshot_uses_prior_values ... ok', 'test transfer_reports_unsigned_before_signed_and_keeps_first_stamp ... ok', '', 'test result: ok. 18 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '', 'running 2 tests', 'test source_rows_match_node115_0x3beb980_mode_four_from_0x446be39 ... ok', 'test capacity_matches_node115_0x446bdd0_end_to_end ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.09s', '', '', 'running 2 tests', 'test finish_matches_node115_0x44a9430 ... ok', 'test convert_matches_node115_0x3694920 ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s', '', '', 'running 2 tests', 'test amount_matches_node115_0x44a9430_end_to_end ... ok', 'test amount_with_parameters_matches_node115_0x44a9430_end_to_end ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.14s', '', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '$ python3 -B tools/vaults_registry_i3925.py --overlaps', 'node115 window overlaps: 0']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    print('RE-001-i3925-vaults-membership', SHA, 'capstone', capstone.__version__)
    image = cpu.load_image(expected=SHA)
    edges = calls(image)
    results = check_membership(image)
    for name, output in [('calls.txt', edges), ('cases.txt', results)]:
        path = HERE / name
        if sys.argv[1:] == ['--write']:
            path.write_text(output)
        assert path.read_text() == output
    print('Pinned sites and comparison results verified.')


if __name__ == '__main__':
    main()
