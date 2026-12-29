#!/usr/bin/env python3
"""Rebuild and verify RE-001-i3925-vaults-perp-dex-state-json (node 115, issue 3925).

Default: check the committed bodies.bin/records.json against the target (no compiler needed).
--rebuild: rebuild the harness (rustc 1.95.0 ThinLTO) and require the same body and relocations.
--write:   rebuild and rewrite bodies.bin and records.json.
Run from anywhere; paths are resolved relative to the repository root.
"""
import argparse
import glob
import hashlib
import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-001-i3925-vaults-perp-dex-state-json'
TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BIN_NAME = 'hl_node115_vaults_perp_dex_state'
SYMBOL_PART = 'PerpDexState$GT$9serialize'
START, SIZE = 0x2F13010, 357
KEYS = [(b'totalVaultEquity', 0x452490), (b'perpsAtOpenInterestCap', 0x64415E), (b'leadingVaults', 0x644174)]
WINDOW_ID = 'node115-i3925-vaults-perp-dex-state-json-2f13010'

sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def sha(b):
    return hashlib.sha256(b).hexdigest()


def object_functions():
    spec = importlib.util.spec_from_file_location('std_census', ROOT / 'research/work-items/RE-002-node115-std-census/census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.object_functions


def load_target():
    data = TARGET.read_bytes()
    assert sha(data) == TARGET_SHA256, 'target SHA-256 mismatch'
    return data


def va_bytes(data, va, n):
    phoff, = struct.unpack_from('<Q', data, 32)
    phentsize, phnum = struct.unpack_from('<HH', data, 54)
    for i in range(phnum):
        ptype, _, off, vaddr, _, filesz, _, _ = struct.unpack_from('<IIQQQQQQ', data, phoff + i * phentsize)
        if ptype == 1 and vaddr <= va and va + n <= vaddr + filesz:
            return data[off + va - vaddr:off + va - vaddr + n]
    raise ValueError('VA not file-backed: ' + hex(va))


def rows(rel):
    return [{'offset': o, 'kind': k, 'width': 4, 'addend': a} for o, k, a in rel]


def mask_of(relocs):
    mask = set()
    for r in relocs:
        mask.update(range(r['offset'], r['offset'] + 4))
    return mask


class TextView:
    """The .text section addressed by VA (find returns VAs)."""

    def __init__(self, data):
        shoff, = struct.unpack_from('<Q', data, 40)
        entsize, count, shstrndx = struct.unpack_from('<HHH', data, 58)
        sh = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * entsize) for i in range(count)]
        names = sh[shstrndx][4]
        for s in sh:
            n = data[names + s[0]:data.index(bytes(1), names + s[0])]
            if n == b'.text':
                self.va, self.blob = s[3], data[s[4]:s[4] + s[5]]

    def find(self, needle, pos):
        k = self.blob.find(needle, max(pos - self.va, 0))
        return -1 if k < 0 else k + self.va

    def __getitem__(self, va):
        return self.blob[va - self.va]


def masked_hits(data, body, relocs):
    mask = mask_of(relocs)
    runs, i = [], 0
    while i < len(body):
        if i in mask:
            i += 1
            continue
        j = i
        while j < len(body) and j not in mask:
            j += 1
        runs.append((j - i, i))
        i = j
    length, off = max(runs)
    anchor, hits, pos = body[off:off + length], [], 0
    TEXT = TextView(data)
    while True:
        k = TEXT.find(anchor, pos)
        if k < 0:
            break
        st = k - off
        if all(body[x] == TEXT[st + x] for x in range(len(body)) if x not in mask):
            hits.append(st)
        pos = k + 1
    return hits


def rebuild():
    env = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_BUILD_JOBS=os.environ.get('CARGO_BUILD_JOBS', '4'))
    with tempfile.TemporaryDirectory(prefix='i3925-pds-') as tmp:
        env['CARGO_TARGET_DIR'] = tmp
        subprocess.run(['cargo', '+1.95.0', 'build', '--locked', '--release', '--target', 'x86_64-unknown-linux-gnu',
                        '--manifest-path', str(HERE / 'harness/Cargo.toml')], cwd=str(ROOT), env=env, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        found = []
        for p in sorted(glob.glob(tmp + '/x86_64-unknown-linux-gnu/release/deps/' + BIN_NAME + '-*.rcgu.o')):
            if p.endswith('.rcgu.o.rcgu.o'):
                continue
            obj = Path(p).read_bytes()
            if obj[:4] != b'\x7fELF':
                continue
            for syms, body, rel in object_functions()(obj):
                if any(SYMBOL_PART in s for s in syms):
                    found.append((syms[0], body, rows(rel)))
    return found


def check(data, body, relocs):
    fde = [r for r in fde_extents(data)[1] if r['start'] == START]
    assert len(fde) == 1 and fde[0]['end'] - fde[0]['start'] == SIZE and fde[0]['section'] == '.text', 'FDE extent'
    target = va_bytes(data, START, SIZE)
    res = bp.compare(body, target, relocs)
    assert res['relocation_qualified'] and not res['non_relocation_difference_offsets'], res
    hits = masked_hits(data, body, relocs)
    assert hits == [START], [hex(h) for h in hits]
    dests = [START + r['offset'] + 4 + struct.unpack_from('<i', target, r['offset'])[0] for r in relocs]
    for key, va in KEYS:
        assert va_bytes(data, va, len(key)) == key and va in dests, key
    neg = {'bit_flips_rejected': 0, 'bit_flip_sites': 0, 'reloc_shifts_rejected': 0, 'truncation_rejected': 0}
    mask = mask_of(relocs)
    for i in range(SIZE):
        if i in mask:
            continue
        neg['bit_flip_sites'] += 1
        flipped = bytearray(body)
        flipped[i] ^= 1
        if not bp.compare(bytes(flipped), target, relocs)['relocation_qualified']:
            neg['bit_flips_rejected'] += 1
    for k in range(len(relocs)):
        shifted = [dict(r) for r in relocs]
        shifted[k]['offset'] += 8
        try:
            ok = bp.compare(body, target, shifted)['relocation_qualified']
        except Exception:
            ok = False
        neg['reloc_shifts_rejected'] += not ok
    try:
        bp.compare(body[:-1], target, relocs)
    except Exception:
        neg['truncation_rejected'] = 1
    return res, dests, neg


def direct_callers(data, dest):
    """VAs of E8/E9 rel32 instructions in .text whose destination is dest (byte scan, not decoded)."""
    text, out = TextView(data), []
    blob = text.blob
    for i in range(len(blob) - 5):
        if blob[i] in (0xE8, 0xE9) and text.va + i + 5 + struct.unpack_from('<i', blob, i + 1)[0] == dest:
            out.append(hex(text.va + i))
    return out


EXPECTED_OFFLINE_LOG_EXACT = ['$ rustc +1.95.0 -V', 'rustc 1.95.0 (59807616e 2026-04-14)', '$ sha256sum artifacts/node/115/hl-node', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', '$ python3 research/work-items/RE-001-i3925-vaults-perp-dex-state-json/verify.py --rebuild --callers', 'rebuilt PerpDexState serialize bodies of 357 B: 1', 'rebuild reproduces committed body and relocations', 'target extent 0x2f13010 357 B; masked occurrences in target: 1', "comparison {'bytes': 357, 'raw_equal_bytes': 321, 'relocation_bytes': 36, 'equal_non_relocation_bytes': 321, 'raw_equal': False, 'relocation_qualified': True}", "relocation destinations ['0x452490', '0x2ebfd30', '0x64415e', '0x2ec6df0', '0x644174', '0x2ec1690', '0x64e0b08', '0x2ef3770', '0x2ef3770']", "negative controls {'bit_flips_rejected': 321, 'bit_flip_sites': 321, 'reloc_shifts_rejected': 9, 'truncation_rejected': 1}", "rel32 sites into 0x2f13010 ['0x2ec10cc', '0x2ec1116']", "rel32 sites into 0x2ec0ff0 ['0x2f13524']", "rodata 0x6441c6 b'userState'", "rodata 0x6441cf b'perpDexStates'", 'VERIFIED research/work-items/RE-001-i3925-vaults-perp-dex-state-json: 1/1 FDE relocation-qualified, 357 B, 0 non-relocation differences', '$ objdump -d -M intel --no-show-raw-insn --start-address=0x2f134b0 --stop-address=0x2f135cc artifacts/node/115/hl-node | grep -E "lea +rsi|call|mov +edx"', ' 2f134e7:\tlea    rsi,[rip+0xfffffffffd730cd8]', ' 2f134f3:\tmov    edx,0x9', ' 2f134fb:\tcall   2ec85c0', ' 2f13510:\tlea    rsi,[rip+0xfffffffffd730cb8]', ' 2f1351c:\tmov    edx,0xd', ' 2f13524:\tcall   2ec0ff0', ' 2f13574:\tcall   QWORD PTR [rip+0x35cd58e]', ' 2f13584:\tmov    edx,0x1', ' 2f1359d:\tcall   2ef3770', ' 2f135ae:\tmov    edx,0x1', ' 2f135c1:\tcall   2ef3770', '$ objdump -d -M intel --no-show-raw-insn --start-address=0x2f13010 --stop-address=0x2f13175 artifacts/node/115/hl-node | grep -E "rdi\\+0x(10|30)|rbx\\+0x(18|20)|call|mov +edx"', ' 2f13020:\tmov    r15,QWORD PTR [rdi+0x10]', ' 2f13024:\tmov    r12,QWORD PTR [rdi+0x30]', ' 2f13053:\tlea    rcx,[rbx+0x18]', ' 2f13063:\tmov    edx,0x10', ' 2f13068:\tcall   2ebfd30', ' 2f13090:\tlea    rcx,[rbx+0x20]', ' 2f130a0:\tmov    edx,0x16', ' 2f130a5:\tcall   2ec6df0', ' 2f130c7:\tmov    edx,0xd', ' 2f130cf:\tcall   2ec1690', ' 2f13122:\tcall   QWORD PTR [rip+0x35cd9e0]', ' 2f1312d:\tmov    edx,0x1', ' 2f13146:\tcall   2ef3770', ' 2f13157:\tmov    edx,0x1', ' 2f1316a:\tcall   2ef3770', '$ python3 research/work-items/RE-001-i3925-vaults-perp-dex-state-json/register.py', '1 unclaimed of 1 records: 0 added, 1 replaced', '$ python3 -m unittest tests.test_vaults_i3925_perp_dex_state_json_115 tests.test_vaults_i3925_ser5_relocations_115', '......', '----------------------------------------------------------------------', 'Ran 6 tests in 2.507s', '', 'OK']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument('--rebuild', action='store_true')
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--callers', action='store_true', help='print rel32 call sites into the window and its caller')
    args = ap.parse_args()
    data = load_target()
    if args.rebuild or args.write:
        found = [f for f in rebuild() if len(f[1]) == SIZE]
        print('rebuilt PerpDexState serialize bodies of', SIZE, 'B:', len(found))
        assert len(found) == 1, 'expected one JSON PerpDexState::serialize body of the target size'
        sym, body, relocs = found[0]
    if args.write:
        res, dests, neg = check(data, body, relocs)
        (HERE / 'bodies.bin').write_bytes(body)
        rec = {'id': WINDOW_ID, 'start': START, 'end': START + SIZE, 'start_va': hex(START), 'size': SIZE,
               'symbol': sym, 'body_offset': 0, 'body_sha256': sha(body),
               'source_offset': 0, 'source_body_sha256': sha(body),
               'target_body_sha256': sha(va_bytes(data, START, SIZE)), 'relocations': relocs,
               'target_relocation_destinations': [hex(d) for d in dests],
               'json_keys': [k.decode() for k, _ in KEYS],
               'comparison': {k: v for k, v in res.items() if k != 'raw_difference_offsets'},
               'negative_controls': neg}
        (HERE / 'records.json').write_text(json.dumps({'packet': REL, 'target_sha256': TARGET_SHA256,
                                                       'records': [rec]}, indent=1) + '\n')
    recs = json.loads((HERE / 'records.json').read_text())['records']
    assert len(recs) == 1
    rec = recs[0]
    body = (HERE / 'bodies.bin').read_bytes()
    assert sha(body) == rec['body_sha256'] == rec['source_body_sha256'] and rec['source_offset'] == 0
    if args.rebuild:
        assert body == found[0][1] and rec['relocations'] == found[0][2], 'rebuild differs from committed body'
        print('rebuild reproduces committed body and relocations')
    res, dests, neg = check(data, body, rec['relocations'])
    assert [hex(d) for d in dests] == rec['target_relocation_destinations']
    assert neg == rec['negative_controls']
    print('target extent', hex(START), SIZE, 'B; masked occurrences in target: 1')
    print('comparison', {k: res[k] for k in ('bytes', 'raw_equal_bytes', 'relocation_bytes', 'equal_non_relocation_bytes',
                                              'raw_equal', 'relocation_qualified')})
    print('relocation destinations', rec['target_relocation_destinations'])
    print('negative controls', neg)
    if args.callers:
        print('rel32 sites into', hex(START), direct_callers(data, START))
        print('rel32 sites into 0x2ec0ff0', direct_callers(data, 0x2EC0FF0))
        for va, n in ((0x6441C6, 9), (0x6441CF, 13)):
            print('rodata', hex(va), va_bytes(data, va, n))
    print('VERIFIED', REL + ': 1/1 FDE relocation-qualified,', SIZE, 'B, 0 non-relocation differences')


if __name__ == '__main__':
    main()
