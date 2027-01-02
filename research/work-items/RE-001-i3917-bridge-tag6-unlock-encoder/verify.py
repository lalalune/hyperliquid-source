"""Rebuild the BridgeRequest tag 6 ABI tuple encoder 0x44ea040 of node #115 and compare it.

Builds harness/ (ethers-core 2.0.14, Rust 1.95.0, codegen-units 2) and harness_min/
(the same type pinned alone), extracts the AbiEncode::encode body for
(String, U256, Vec<Address>, Vec<Address>, Vec<U256>, u64), places its 32 RELA fields
against ELF destinations and compares with the target FDE. Never executes the node.
"""
import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x44ea040, 0x44ea7f4
CALLER, SITE = 0x4526230, 0x4526ac5
BATCH6 = ROOT / 'research/work-items/RE-011-node115-bridge-identity-batch-6/records.json'
GOT_ENTRY = {'_rjem_malloc': 0x6355830, '_rjem_sdallocx': 0x635de30, 'encode_abi': 0x169e350,
             'handle_alloc_error': 0x141e251, 'handle_error': 0x141e264, 'panic_in_cleanup': 0x1680cab}
DIRECT = {'outer': 0x44e1830, 'vector': 0x44e3500, 'recursive': 0x3d8fae0, '_Unwind_Resume': 0x63f0a50}
SYMBOL_ROLES = [('_rjem_malloc', ('_rjem_malloc',)), ('_rjem_sdallocx', ('_rjem_sdallocx',)),
                ('ethabi::encoder::encode', ('encode_abi',)), ('alloc::handle_alloc_error', ('handle_alloc_error',)),
                ('raw_vec::handle_error', ('handle_error',)), ('panicking::panic_in_cleanup', ('panic_in_cleanup',)),
                ('_Unwind_Resume', ('_Unwind_Resume',)),
                ('drop_in_place::<alloc::vec::Vec<ethabi::token::token::Token>>', ('vector',)),
                ('drop_in_place::<ethabi::token::token::Token>', ('outer', 'recursive'))]
WANTED = ('<(alloc::string::String, primitive_types::U256, alloc::vec::Vec<primitive_types::H160>, '
          'alloc::vec::Vec<primitive_types::H160>, alloc::vec::Vec<primitive_types::U256>, u64) '
          'as ethers_core::abi::codec::AbiEncode>::encode')


def demangle(names):
    out = subprocess.run(['c++filt', '-s', 'rust'], input='\n'.join(names) + '\n', text=True,
                         capture_output=True, check=True).stdout.splitlines()
    return [re.sub(r'\[[0-9a-f]{16}\]', '', x) for x in out]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build(harness, out):
    meta = json.loads(subprocess.check_output(['cargo', '+1.95.0', 'metadata', '--no-deps', '--format-version', '1',
                                               '--manifest-path', str(harness / 'Cargo.toml')], cwd=ROOT))
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--locked', '--manifest-path', str(harness / 'Cargo.toml'),
           '--target-dir', str(out), '--bin', meta['packages'][0]['name'], '--', '-C', 'save-temps', '-C', 'symbol-mangling-version=v0']
    subprocess.run(cmd, check=True, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    found = []
    for obj in sorted((out / 'release/deps').glob('*.rcgu.o')):
        if obj.name.endswith('.o.rcgu.o'):
            continue
        data = obj.read_bytes()
        secs = sections(data)
        tables = {s['name']: data[s['offset']:s['offset'] + s['size']] for s in secs}
        symbols = list(struct.iter_unpack('<IBBHQQ', tables['.symtab']))
        strings = tables['.strtab']
        names = [n for n in tables if n.startswith('.text._R')]
        for name, plain in zip(names, demangle([n[6:] for n in names])):
            if plain != WANTED:
                continue
            body = tables[name]
            rows = []
            for off, info, add in struct.iter_unpack('<QQq', tables['.rela' + name]):
                n = symbols[info >> 32][0]
                rows.append(dict(offset=off, type=info & 0xffffffff, addend=add,
                                 symbol=strings[n:strings.index(0, n)].decode()))
            for r, plain_sym in zip(rows, demangle([r['symbol'] for r in rows])):
                r['symbol'] = plain_sym
            found.append(dict(object=obj.name.split('.', 1)[1], section=name[6:], body=body, rows=rows))
    if len(found) != 1:
        raise SystemExit('expected one 6-tuple encoder, found %d' % len(found))
    return found[0]


def compare(body, target, mask):
    return [i for i in range(max(len(body), len(target)))
            if i >= len(body) or i >= len(target) or (i not in mask and body[i] != target[i])]


SHARD = 'research/byte-windows/dep-vendored-crates-06.json'
WINDOW_ID = 'node115-i3917-bridge-unlock-44ea040'


def register(rec):
    rel = HERE.relative_to(ROOT).as_posix()
    basis = 'Complete .text FDE, direct tag 6 call at 0x4526ac5 from the BridgeRequest dispatcher 0x4526230 and v0 symbol type'
    window = dict(id=WINDOW_ID, label='Bridge validator set unlock tuple encoder (BridgeRequest tag 6)',
                  component='bridge', dependency='vendored-crates', target='node115', start=START, end=END,
                  target_body_sha256=rec['placed_sha256'],
                  source=dict(path=rel + '/unlock.placed.bin', encoding='binary', offset=0, length=END - START,
                              body_sha256=rec['placed_sha256']),
                  source_kind='Rust 1.95.0 ethers-core 2.0.14 AbiEncode monomorphization and ELF-based placement',
                  boundary_basis=basis, evidence=rel + '/records.json', relocations=None,
                  prior_candidate=dict(source=dict(path=rel + '/unlock.o.bin', encoding='binary', offset=0,
                                                   length=END - START, body_sha256=rec['unlinked_sha256']),
                                       source_kind='Rust 1.95.0 ethers-core 2.0.14 AbiEncode monomorphization',
                                       boundary_basis=basis, evidence=rel + '/records.json',
                                       relocations=dict(path=rel + '/records.json',
                                                        pointer=['builds', 'harness', 'relocations'])))
    path = ROOT / SHARD
    shard = json.loads(path.read_text(encoding='utf-8'))
    others = [w for w in shard['windows'] if w['id'] != WINDOW_ID]
    for w in others:
        if not (not (w['start'] < END and START < w['end']) or w.get('target') != 'node115'):
            raise AssertionError(w['id'])
    shard['windows'] = others + [window]
    path.write_text(json.dumps(shard, separators=(',', ':')) + '\n', encoding='utf-8')
    index_path = ROOT / "research/byte-windows.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    for name in ("records.json", "unlock.o.bin", "unlock.placed.bin"):
        index["evidence_sha256"][rel + "/" + name] = sha((HERE / name).read_bytes())
    index_path.write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    if not (sha(image) == SHA):
        raise AssertionError('wrong target')
    secs = {s['name']: s for s in sections(image)}
    bounds = {f['start']: f['end'] for f in eh_frame_records(image)[1]}
    if not (bounds[START] == END):
        raise AssertionError('FDE extent')
    t = secs['.text']
    text, base = image[t['offset']:t['offset'] + t['size']], t['address']
    if not (CALLER <= SITE < bounds[CALLER] and text[SITE - base] == 0xe8):
        raise AssertionError()
    if not (SITE + 5 + struct.unpack_from('<i', text, SITE + 1 - base)[0] == START):
        raise AssertionError('call edge')
    target = text[START - base:END - base]
    rd = secs['.rela.dyn']
    rela = list(struct.iter_unpack('<QQq', image[rd['offset']:rd['offset'] + rd['size']]))
    g = secs['.got']
    dest = dict(DIRECT)
    for role, entry in GOT_ENTRY.items():
        slot, = [va for va, kind, add in rela if kind == 8 and add == entry and g['address'] <= va < g['address'] + g['size']]
        dest[role] = slot
    b6 = {r['offset']: r['binding'] for r in json.loads(BATCH6.read_text())['functions']['unlock']['relocations']}
    report = dict(sha256=SHA, start=START, end=END, call=[CALLER, SITE, START],
                  rustc=subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip(),
                  destinations={k: hex(v) for k, v in sorted(dest.items())}, builds={})
    files = {}
    (ROOT / 'work').mkdir(exist_ok=True)
    for key in ('harness', 'harness_min'):
        with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
            got = build(HERE / key, Path(tmp))
        body, rows = got['body'], got['rows']
        mask = set()
        for r in rows:
            mask.update(range(r['offset'], r['offset'] + 4))
        diff = compare(body, target, mask)
        rec = dict(object=got['object'], section=got['section'], bytes=len(body), unlinked_sha256=sha(body),
                   relocation_fields=len(rows), relocation_bytes=len(mask),
                   non_relocation_differences=len(diff),
                   difference_span=[hex(diff[0]), hex(diff[-1])] if diff else None)
        report['builds'][key] = rec
        if key == 'harness_min':
            if not (diff):
                raise AssertionError('negative control unexpectedly matched')
            continue
        if not (not diff and len(body) == len(target)):
            raise AssertionError('harness mismatch')
        if not (sorted(b6) == [r['offset'] for r in rows]):
            raise AssertionError('field offsets differ from batch 6')
        for r in rows:
            roles = [rs for pat, rs in SYMBOL_ROLES if pat in r['symbol']][0]
            if not (b6[r['offset']] in roles):
                raise AssertionError((r, b6[r['offset']]))
            if not (r['addend'] == -4 and r['type'] == (9 if roles[0] in GOT_ENTRY else 4)):
                raise AssertionError(r)
            r['binding'] = b6[r['offset']]

        def place(rows_):
            out = bytearray(body)
            for r in rows_:
                struct.pack_into('<i', out, r['offset'], dest[r['binding']] + r['addend'] - (START + r['offset']))
            return bytes(out)

        placed = place(rows)
        if not (placed == target):
            raise AssertionError('placed body differs')
        shifted = sum(place([dict(x, addend=x['addend'] + 8) if j == i else x for j, x in enumerate(rows)]) != target
                      for i in range(len(rows)))
        merged = place([dict(x, binding='outer') if x['binding'] == 'recursive' else x for x in rows]) != target
        if not (shifted == len(rows) and merged):
            raise AssertionError()
        rec.update(placed_sha256=sha(placed), placed_equal_bytes=len(target), shift8_rejected=shifted,
                   merged_drop_rejected=merged,
                   relocations=[dict(offset=r['offset'], type=r['type'], addend=r['addend'], binding=r['binding'],
                                     destination=hex(dest[r['binding']]), symbol=r['symbol']) for r in rows])
        files['unlock.o.bin'] = body
        files['unlock.placed.bin'] = placed
    files['records.json'] = (json.dumps(report, indent=2) + '\n').encode()
    for name, value in files.items():
        if args.write:
            (HERE / name).write_bytes(value)
        if not ((HERE / name).read_bytes() == value):
            raise AssertionError(name + ' drift')
    if args.register:
        register(report['builds']['harness'])
    print(json.dumps({k: {kk: vv for kk, vv in v.items() if kk != 'relocations'} for k, v in report['builds'].items()}, indent=1))
    print('VERIFY_PASS')


if __name__ == '__main__':
    main()
