"""RE-001 #3925. BTreeMap to compact follower rows, Linux x86-64 node 115."""
import re
import argparse
import io
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Run without -O")
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import vaults_registry_i3925 as registry
from byte_progress import compare

EXPECTED_OFFLINE_LOG_EXACT = ['$ rustc +1.95.0 -vV', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', '$ python3 -B research/work-items/RE-001-i3925-vaults-follower-demotion/verify.py', 'RE-001-i3925-vaults-follower-demotion a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', 'fresh home and target cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu', 'control cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu --features plain', 'fresh home and target cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu', 'control cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu --features plain', '0x44ad9e0 0x44ae056 e8f55482ff -> 0x3cd3550', '0x3cd3550 0x3cd3614 e867001000 -> 0x3dd3680', "GOT RELATIVE {'0x64df498': '0x141e264', '0x64df480': '0x6355830', '0x64df4c0': '0x1680cab', '0x64df4a0': '0x635de30'}", 'nonzero and plain sizes 769 753', 'raw equal 714 unmasked differences []', "rejected 769 mutations, masked .text occurrences ['0x3dd3680']", "destinations ['0x64df498', '0x64df480', '0x3913600', '0x3913600', '0x43bd910', '0x3913600', '0x64df4c0', '0x3913600', '0x64df4c0', '0x64df4a0', '0x63f0a50', '0x3913600', '0x63f0a50', '0x64df4c0']", 'two clean builds and plain controls agree', '$ cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-001-i3925-vaults-follower-demotion/Cargo.toml', '', 'running 2 tests', 'test tests::ordered_rows_survive_demotion ... ok', 'test tests::row_layout ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', '', '$ python3 -B tools/vaults_registry_i3925.py --overlaps', 'node115 window overlaps: 0']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


V = runpy.run_path(str(HERE.parent / 'RE-001-i3925-vaults-vault-rmp-serialize/verify.py'))
read, sha = V['va_bytes'], V['sha']
START, SIZE = 0x3dd3680, 769
NEXT, RESERVE, RESUME = 0x3913600, 0x43bd910, 0x63f0a50
ERROR, MALLOC, PANIC, FREE = 0x64df498, 0x64df480, 0x64df4c0, 0x64df4a0
GOT = {ERROR: 0x141e264, MALLOC: 0x6355830, PANIC: 0x1680cab, FREE: 0x635de30}
SYMBOLS = {
    NEXT: '10dying_next17h', RESERVE: '21do_reserve_and_handle17h',
    RESUME: '_Unwind_Resume', ERROR: '5alloc7raw_vec12handle_error',
    MALLOC: '_rjem_malloc', PANIC: '4core9panicking16panic_in_cleanup', FREE: '_rjem_sdallocx',
}
PLAN = {55: ERROR, 77: MALLOC, 295: NEXT, 503: NEXT, 572: RESERVE,
        614: NEXT, 630: PANIC, 663: NEXT, 679: PANIC, 713: FREE,
        721: RESUME, 743: NEXT, 759: RESUME, 765: PANIC}
CALLERS = {0x44ad9e0: (2367, 0x44ae056, 0x3cd3550), 0x3cd3550: (1119, 0x3cd3614, START)}


def build():
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + '/home', CARGO_TARGET_DIR=tmp, RUSTFLAGS='-C save-temps')
        result = []
        for features in ([], ['--features', 'plain']):
            cmd = ['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release',
                   '--target', 'x86_64-unknown-linux-gnu', *features]
            print('fresh home and target' if not features else 'control', *cmd, flush=True)
            run = subprocess.run(cmd, cwd=HERE, env=env, capture_output=True, text=True)
            if run.returncode:
                print(run.stderr, file=sys.stderr)
                run.check_returncode()
            deps = Path(tmp) / 'x86_64-unknown-linux-gnu/release/deps'
            # Select the linked crate's CGUs, excluding the previous feature build.
            files = set(deps.glob('follower_demote-*.follower_demote.*.rcgu.o'))
            if not features:
                first = files
            else:
                files -= first
            row, = [(s, b, r) for f in files for s, b, r in V['object_relocated_functions'](f.read_bytes())
                    if 'vec..spec_from_iter..SpecFromIter' in s and '9from_iter' in s]
            result.append(row)
        return result


def bindings(data):
    sizes = {START: SIZE, NEXT: 938, RESERVE: 142, **{a: r[0] for a, r in CALLERS.items()}}
    for r in V['fde_extents'](data)[1]:
        a = r['start']
        if a in sizes:
            assert r['section'] == '.text' and r['end'] == a + sizes.pop(a)
    assert not sizes
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, (size, pc, dest) in CALLERS.items():
        ins = list(cs.disasm_lite(read(data, a, size), a))
        assert ins[-1][0] + ins[-1][1] == a + size
        assert (pc, 5, 'call', hex(dest)) in ins
        print(hex(a), hex(pc), read(data, pc, 5).hex(), '->', hex(dest))
    elf = ELFFile(io.BytesIO(data))
    got = elf.get_section_by_name('.got')
    for slot in GOT:
        assert slot % 8 == 0 and got['sh_addr'] <= slot <= got['sh_addr'] + got['sh_size'] - 8
    dyn = elf.get_section_by_name('.rela.dyn').data()
    assert sorted((a, k, v) for a, k, v in struct.iter_unpack('<QQq', dyn) if a in GOT) == sorted(
        (a, 8, v) for a, v in GOT.items())
    print('GOT RELATIVE', {hex(a): hex(v) for a, v in GOT.items()})
    branch = read(data, RESUME, 6)
    assert branch[:2] == b'\xff\x25'
    slot = RESUME + 6 + struct.unpack_from('<i', branch, 2)[0]
    plt = elf.get_section_by_name('.rela.plt')
    jump, = [r for r in plt.iter_relocations() if r['r_offset'] == slot]
    assert slot == 0x64ee178 and jump['r_info_type'] == 7
    assert elf.get_section(plt['sh_link']).get_symbol(jump['r_info_sym']).name == '_Unwind_Resume'


def destinations(target):
    return [START + p + 4 + struct.unpack_from('<i', target, p)[0] for p in PLAN]


def report(data, compiled):
    bindings(data)
    (symbol, body, rels), (bad_symbol, plain, _) = compiled
    print('nonzero and plain sizes', len(body), len(plain))
    assert len(body) == SIZE and len(plain) != SIZE
    assert [r['offset'] for r in rels] == list(PLAN)
    names = {}
    for r, dest in zip(rels, PLAN.values()):
        p, name = r['offset'], r['symbol']
        assert r['kind'] == (9 if dest in GOT else 4) and r['addend'] == -4
        assert r['width'] == 4 and body[p:p+4] == bytes(4)
        assert SYMBOLS[dest] in name and names.setdefault(dest, name) == name
        assert body[p-2:p] == b'\xff\x15' if dest in GOT else body[p-1] == 0xe8
    target = read(data, START, SIZE)
    comparison = compare(body, target, rels)
    print('raw equal', comparison['raw_equal_bytes'], 'unmasked differences',
          comparison['non_relocation_difference_offsets'])
    assert comparison['relocation_qualified'] and destinations(target) == list(PLAN.values())
    for i in range(SIZE):
        corrupt = bytearray(target)
        corrupt[i] ^= 1
        assert not compare(body, corrupt, rels)['relocation_qualified'] or destinations(corrupt) != list(PLAN.values())
    hits = V['masked_hits'](data, body, rels)
    print('rejected', SIZE, 'mutations, masked .text occurrences', list(map(hex, hits)))
    print('destinations', list(map(hex, destinations(target))))
    return body, dict(target_sha256=sha(data), start=START, end=START+SIZE, symbol=symbol,
                      source_body_sha256=sha(body), target_body_sha256=sha(target), relocations=rels,
                      destinations=list(map(hex, destinations(target))), comparison=comparison,
                      masked_hits=list(map(hex, hits)), rejected=SIZE,
                      plain_control=dict(symbol=bad_symbol, size=len(plain), sha256=sha(plain)))


def unhashed(data):
    # rustc symbol hashes depend on the checkout path; names, bytes and destinations do not.
    return re.sub(rb'17h[0-9a-f]{16}E([.]llvm[.][0-9]+)?', b'17hE', data)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    write = parser.parse_args().write
    data = V['load_target']()
    print(HERE.name, sha(data), 'capstone', capstone.__version__)
    built = build()
    assert built == build(), 'clean builds differ'
    blob, record = report(data, built)
    for name, payload in [('bodies.bin', blob), ('records.json', (json.dumps(record, indent=2)+'\n').encode())]:
        if write:
            (HERE / name).write_bytes(payload)
        assert unhashed((HERE / name).read_bytes()) == unhashed(payload)
    if not write:
        w, = [w for w in registry.load()['windows'] if w['target'] == 'node115'
              and w['start'] < START + SIZE and START < w['end']]
        assert (w['start'], w['end'], w.get('dependency')) == (START, START + SIZE, 'rust-alloc')
        assert w['source']['body_sha256'] == sha(blob)
    print('two clean builds and plain controls agree')
