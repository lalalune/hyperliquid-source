"""Static TwapTracker graph and placement for Linux x86-64 node #115."""
import argparse
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / 'research/work-items'
sys.path.insert(0, str(ITEMS / 'RE-006-i3915-book-link'))
from book import (PROBE, WAVE2, Target, SHA, byte_windows_io, SHARD, check, prior,
                  sha, word, equal, reject, flip, unwind, calls, witnesses)

STARTS = (0x5a0d240, 0x5a0c6a0)
KEYS = (b'running_heap', b'user_to_id_to_state', b'user_to_id_to_waiting')
ENDPOINTS = ((0x5a0c010, 0x5a0df20), (0x5a0bcd0, 0x5a0e240))


def discover(t):
    # Follow direct calls through the other FDEs before linking either subject.
    expected = {x for pair in ENDPOINTS for x in pair}
    for row in json.loads(SHARD.read_text())['windows']:
        a = row['start']
        if a in expected:
            src = row['source']
            i = src['offset']
            b = (ROOT / src['path']).read_bytes()[i:i+row['end']-a]
            equal(sha(b), src['body_sha256'])
            equal(b, t.code(a))
            expected.remove(a)
    equal(expected, set())
    result = {}
    for a, f in sorted(t.frames.items()):
        n = f['end']-a
        if n not in (831, 844, 1950, 1962):
            continue
        children = list(calls(t, a).values())
        if n == 844:
            if children.count(0x5a0fb90) == 4:
                equal(children.count(0x5a0f9e0), 0)
                key = (1, KEYS[0])
            elif children.count(0x5a0f9e0) == 3 and children.count(0x5a0fb90) == 1:
                key = (0, KEYS[0])
            else:
                continue
            path = [a, children[1]]
        elif 0x51356d0 in children:
            owned = int(n == 831)
            path = [a]
            for lengths in ([(835, 847), (831,), (579,)] if owned else [(1631,)]):
                child, = {x for x in calls(t, path[-1]).values() if x in t.frames
                          and t.frames[x]['end']-x in lengths}
                path.append(child)
            endpoint, = set(calls(t, path[-1]).values()).intersection(ENDPOINTS[owned])
            path.append(endpoint)
            key = (owned, KEYS[1+ENDPOINTS[owned].index(endpoint)])
        else:
            continue
        check(key not in result, 'ambiguous path')
        result[key] = a
        print(key[0], key[1].decode(), ' -> '.join(f'{x:#x}/{len(t.code(x))}' for x in path),
              sha(t.code(a)))
    equal(len(result), 6)
    return result


def extract(folder):
    out = {}
    for path in sorted((folder / 'release/deps').glob(
            'orderbook_rmp_wave3-*.orderbook_rmp_wave3.*.rcgu.o')):
        data = path.read_bytes()
        if not data.startswith(b'\x7fELF'):
            continue
        obj = ELFFile(io.BytesIO(data))
        st = obj.get_section_by_name('.symtab')
        for sym in st.iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or '..twap..TwapTracker' not in sym.name:
                continue
            if '9serialize' not in sym.name or sym['st_size'] not in (766, 1074):
                continue
            idx = sym['st_shndx']
            sec = obj.get_section(idx)
            raw = sec.data()
            check(sym['st_value'] == 0 and sec.name == '.text.'+sym.name and
                  len(raw) == sym['st_size'], 'STT_FUNC bounds')
            key = (len(raw) == 1074, 'TrackerExt' in sym.name)
            check(key not in out, 'duplicate writer')
            rels = obj.get_section_by_name('.rela'+sec.name)
            equal(rels['sh_info'], idx)
            rows = []
            for r in rels.iter_relocations():
                name = st.get_symbol(r['r_info_sym'])
                k = r['r_info_type']
                if k == 2:
                    s = obj.get_section(name['st_shndx'])
                    check(s.name.startswith('.rodata') and name['st_value'] == 0, 'literal')
                    dest = s.data()
                    check(dest in KEYS, 'unknown key')
                else:
                    equal(k, 4)
                    dest = name.name or obj.get_section(name['st_shndx']).name.removeprefix('.text.')
                rows.append((r['r_offset'], k, r['r_addend'], dest))
            frames = obj.get_section_by_name('.eh_frame').data()
            pc, = [x['r_offset'] for x in obj.get_section_by_name('.rela.eh_frame').iter_relocations()
                   if st.get_symbol(x['r_info_sym'])['st_shndx'] == idx and
                   (x['r_info_type'], x['r_addend']) == (2, 0)]
            f = pc-8
            c = pc-4-word(frames, pc-4)
            check(0 <= c < f and word(frames, pc) == 0 and word(frames, pc+4) == len(raw),
                  'object FDE')
            out[key] = (sym.name, raw, rows, frames[c:c+4+word(frames, c)],
                        frames[f:f+4+word(frames, f)])
    equal(len(out), 4)
    return out
def build():
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        subprocess.run(['cargo', '+1.95.0', 'build', '-j4', '--release', '--locked', '--offline',
                        '--manifest-path', str(PROBE / 'harness/Cargo.toml'), '--target-dir', tmp],
                       check=True, env=dict(os.environ, RUSTFLAGS='-C save-temps'))
        return extract(Path(tmp))


def place(a, raw, rows, links, rmp, literals):
    out = bytearray(raw)
    owned = STARTS.index(a)
    field = KEYS[0]
    bound = []
    proof = []
    for i, k, add, sym in rows:
        check(out[i:i+4] == bytes(4) and add == -4, 'unplaced RELA')
        if k == 2:
            equal(raw[i-3:i], bytes.fromhex('0f1005' if owned else '488d35'))
            field = sym
            role, dest = sym.decode(), literals[sym]
        else:
            check(k == 4 and raw[i-1] == 0xe8, 'direct call')
            if 'collect_seq' in sym or 'collect_map' in sym:
                equal('collect_seq' in sym, field == KEYS[0])
                role, dest = 'collect_'+field.decode(), links[owned, field]
                bound.append(field)
            else:
                role, = [key for key in rmp if key in sym]
                dest = rmp[role][owned]
        struct.pack_into('<i', out, i, dest+add-(a+i))
        proof.append(f'{i:x}/{k}/{role}/{dest:x}')
    equal(tuple(bound), KEYS)
    return bytes(out), proof


def verify(t, records, funcs):
    links = discover(t)
    rmp = witnesses(t)
    base, data = t.sections['.rodata']
    keys = b''.join(KEYS)
    prefix = b'LegMapLtvpReserveIndex'
    context = prefix+keys+b'TwapIdactivated'
    equal(data.count(context), 1)
    equal(data.count(keys), 8)
    pos = base+data.index(context)+len(prefix)
    print('key pool', hex(pos), 'of', data.count(keys), 'copies')
    literals = {}
    for key in KEYS:
        literals[key] = pos
        pos += len(key)
    blob = bytearray()
    offsets = {}
    cies = set()
    controls = fields = frames = raw_equal = 0
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for owned, a in enumerate(STARTS):
        caller, site = [(0x535ef10, 0x134), (0x535f0d0, 0x1b8)][owned]
        equal(calls(t, caller)[site], a)
        print(f'caller {caller:#x}..{caller+len(t.code(caller)):#x} +{site:#x} -> {a:#x}')
        r, old = records[a]
        ref = t.code(a)
        for ext in (False, True):
            name, raw, rows, cie, fde = funcs[owned, ext]
            equal([(i, k, d, 4) for i, k, d, _ in rows],
                  [(m['offset'], m['kind'], m['addend'], m['width']) for m in r['relocations']])
            b, proof = place(a, raw, rows, links, rmp, literals)
            diff = [i for i, (x, y) in enumerate(zip(b, ref, strict=True)) if x != y]
            print(f'{a:#x}..{a+len(b):#x} {name} raw {sha(raw)} linked {sha(b)} unequal', diff)
            if not ext:
                equal(diff, ([181, 182, 469, 470], [185, 186, 496, 497])[owned])
                for label, code in [('local', b), ('target', ref)]:
                    for ins in cs.disasm(code, a):
                        if any(ins.address-a <= i < ins.address-a+ins.size for i in diff):
                            print(label, hex(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str)
                continue
            equal(raw, old)
            equal(b, ref)
            count = sum(x == y for x, y in zip(raw, ref, strict=True))
            print(f'  raw {count}/{len(raw)} RELA', *proof)
            frames += unwind(t, a, cie, fde)
            cies.add((t.frames[a]['cie'], cie))
            for i, *_ in rows:
                reject(equal, flip(b, i), ref)
            reject(equal, b[:-1], ref)
            reject(equal, flip(b, 0), ref)
            reject(place, a, raw, rows+rows[:1], links, rmp, literals)
            reject(place, a, raw, [(rows[0][0], rows[0][1], -3, rows[0][3])]+rows[1:],
                   links, rmp, literals)
            for role in KEYS:
                bad = dict(links)
                bad[owned, role] = links[1-owned, role]
                reject(equal, place(a, raw, rows, bad, rmp, literals)[0], ref)
            bad = dict(links)
            bad[owned, KEYS[1]], bad[owned, KEYS[2]] = links[owned, KEYS[2]], links[owned, KEYS[1]]
            reject(equal, place(a, raw, rows, bad, rmp, literals)[0], ref)
            wrong = {key: base+data.index(keys)+keys.index(key) for key in KEYS}
            reject(equal, place(a, raw, rows, links, rmp, wrong)[0], ref)
            controls += 13+len(rows)
            fields += len(rows)
            raw_equal += count
            offsets[a] = len(blob)
            blob.extend(b)
    (addr, cie), = cies
    print(f'shared CIE {addr:#x} {cie.hex()}')
    print(f'{len(offsets)} FDEs, raw {raw_equal}/{len(blob)}, {fields} RELAs, '
          f'placed {len(blob)}/{len(blob)}, frames {frames}+{len(cie)}, '
          f'{controls} controls rejected, SHA256 {sha(blob)}')
    return bytes(blob), offsets


def registry(t, records, blob, offsets, register):
    rel = HERE.relative_to(ROOT).as_posix()
    filename = f'{rel}/placed.bin'
    changes = {}
    for row in json.loads(SHARD.read_text())['windows']:
        a = row['start']
        if a not in offsets:
            continue
        r, raw = records[a]
        old = row.get('prior_candidate', row)
        check(old['id'] == r['id'] and old['source']['body_sha256'] == sha(raw) and
              old['target_body_sha256'] == sha(t.code(a)) and old['end'] == a+len(raw)
              and old['component'] == 'orderbook' and old.get('relocations'), 'prior row')
        source = dict(path=filename, encoding='binary', offset=offsets[a],
                      body_sha256=sha(blob[offsets[a]:offsets[a]+len(raw)]))
        new = dict(old, source=source, prior_candidate=old, relocations=None,
                   evidence=f'{rel}/README.md',
                   boundary_basis='Complete #115 FDE, rustc 1.95.0 ThinLTO, placed from '
                                  'linked witnesses, literals and tested helper assignments')
        check(row == new or (register and row == old), 'unrelated row change')
        changes[old['id']] = new
    check(len(changes) == len(STARTS), 'registry count')
    if register:
        (HERE / 'placed.bin').write_bytes(blob)
        pins = json.loads((ROOT / byte_windows_io.REGISTRY).read_text())['evidence_sha256']
        for name in ('placed.bin', 'tracker.py', 'README.md', 'offline.log'):
            pins[f'{rel}/{name}'] = sha((HERE / name).read_bytes())
        byte_windows_io.replace_windows(ROOT, changes, pins)
    equal((HERE / 'placed.bin').read_bytes(), blob)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--register', action='store_true')
    parser.add_argument('--objects', nargs=2, type=Path)
    args = parser.parse_args()
    t = Target()
    print('RE-006 #3915 TwapTracker', SHA, sys.version.split()[0], elftools.__version__, capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    records = {a: prior(t, WAVE2, a) for a in STARTS}
    if args.objects:
        first, second = args.objects
        check(first.resolve() != second.resolve(), 'distinct builds')
        funcs = extract(first)
        equal(funcs, extract(second))
    else:
        funcs = build()
        equal(funcs, build())
    blob, offsets = verify(t, records, funcs)
    sys.stdout.flush()
    registry(t, records, blob, offsets, args.register)


if __name__ == '__main__':
    main()
