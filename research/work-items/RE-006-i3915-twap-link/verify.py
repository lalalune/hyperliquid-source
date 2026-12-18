"""Offline #115 TWAP placement. Only the Rust build runs. Both executables stay inert."""
import argparse
import hashlib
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

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT / 'research/work-items'
TWAP = ITEMS / 'RE-006-node115-orderbook-twap-writers'
WAVE = ITEMS / 'RE-006-node115-orderbook-fde-wave4'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress
import byte_windows_io
import fde_extents

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SHARD = ROOT / 'research/byte-windows/fp-orderbook.json'
STARTS = (0x5a0df20, 0x5a0e240, 0x5a0e610, 0x5a0e9e0, 0x5aadc20, 0x5aaea80,
          0x5aad830, 0x5ab02c0, 0x5aae170, 0x5aafa10, 0x5aaf290, 0x5aaf910,
          0x5aaff60, 0x5aafe20)


def check(condition, message):
    if not condition:
        raise ValueError(message)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def word(b, i=0):
    return struct.unpack_from('<I', b, i)[0]


class Target:
    def __init__(self):
        data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        check(sha(data) == SHA, 'ELF digest')
        self.frames = {f['start']: f for f in fde_extents.eh_frame_records(data)[1]}
        self.elf = ELFFile(io.BytesIO(data))
        self.sections = {}
        for name in ('.text', '.eh_frame', '.rodata', '.got'):
            s = self.elf.get_section_by_name(name)
            self.sections[name] = s['sh_addr'], s.data()

    def read(self, name, a, n):
        base, b = self.sections[name]
        i = a - base
        check(0 <= i <= len(b)-n, 'section range')
        return b[i:i+n]

    def code(self, a):
        return self.read('.text', a, self.frames[a]['end']-a)


def prior(t, packet, a):
    records = json.loads((packet / 'records.json').read_text())
    check(records['target_sha256'] == SHA, 'witness target')
    r, = [r for r in records['records'] if r['start'] == a]
    i = r['source_offset']
    ref = t.code(a)
    raw = (packet / 'bodies.bin').read_bytes()[i:i+len(ref)]
    check(r['end'] == a+len(ref) and sha(raw) == r['source_body_sha256'], 'witness extent')
    check(not byte_progress.compare(raw, ref, r['relocations'])['non_relocation_difference_offsets'],
          'witness bytes')
    return r, raw


def bindings(t):
    # Operand offsets in other already rebuilt callers, never any TWAP subject.
    links = {}
    for packet, a, i, role in [
        ('RE-006-node115-orderbook-serde-types', 0x591d9c0, 0xed, 'do_reserve_and_handle'),
        ('RE-006-node115-orderbook-serde-types', 0x591dd40, 0x74, 'write_uint'),
        ('RE-006-node115-orderbook-serde-types', 0x5915330, 0x32, 'write_map_len'),
        ('RE-006-node115-orderbook-serde-types', 0x5915330, 0x64, 'write_array_len'),
        ('RE-006-node115-orderbook-serde-types', 0x5915330, 0x8a, 'write_str'),
        ('RE-006-node115-orderbook-hyperliquidity-points', 0x5188190, 0x9e, 'write_uint'),
        ('RE-006-node115-orderbook-hyperliquidity-points', 0x51882a0, 0x35, 'write_map_len'),
        ('RE-006-node115-orderbook-hyperliquidity-points', 0x51882a0, 0x4f, 'write_array_len'),
        ('RE-009-node115-abci-high-exchange-versions', 0x55e7ed0, 0xbf, 'hex'),
        ('RE-009-node115-abci-high-exchange-versions', 0x55e7ed0, 0x1bd, 'finish_grow'),
        ('RE-009-node115-abci-high-exchange-versions', 0x55e83b0, 0xc6, 'write_str'),
        ('RE-009-node115-abci-high-reserve-accumulators', 0x4d76e60, 0xa9, 'write_f64'),
    ]:
        r, _ = prior(t, ITEMS / packet, a)
        m, = [m for m in r['relocations'] if m['offset'] == i]
        b = t.code(a)
        got = role == 'hex'
        check(role in m['symbol'] and m['addend'] == -4 and m['width'] == 4 and
              m.get('kind', m.get('type')) == (9 if got else 4) and
              b[:i].endswith(b'\xff\x15' if got else b'\xe8'), 'witness call '+role)
        dest = a+i+4+struct.unpack_from('<i', b, i)[0]
        if got:
            check(t.read('.got', dest, 8) == bytes(8), 'slot')
            rel, = [r for r in t.elf.get_section_by_name('.rela.dyn').iter_relocations()
                    if r['r_offset'] == dest]
            check(rel['r_info'] == 8 and rel['r_addend'] == 0x2eabb50, 'R_X86_64_RELATIVE')
            encoder = t.code(rel['r_addend'])
            check(encoder[57:60] == bytes.fromhex('488d05') and
                  t.read('.rodata', rel['r_addend']+64+struct.unpack_from('<i', encoder, 60)[0],
                         16) == b'0123456789abcdef', 'hex digits')
        else:
            t.code(dest)
        print(f'witness {a:#x}+{i:#x} {role} -> {dest:#x}')
        links[dest] = role
    marker = t.code(0x57d0b20)
    check(sha(marker) == '97a69885f4ce8f473e5c0139e173b3c35bbee945b4519ffa9ad5d7e5bdbe1aaa',
          'rmp 0.8.14 Marker')
    side, _ = prior(t, ITEMS / 'RE-012-node115-state-encoders', 0x57d3ce0)
    check('Side' in side['symbol'] and len(t.code(0x57d3ce0)) == 322, 'Side')
    links.update({0x57d0b20: 'to_u8', 0x57d3ce0: 'Side'})
    return links


def extract(folder, expected):
    sections = {}
    funcs = {}
    for path in sorted((folder / 'release/deps').glob('named-*.named.*.rcgu.o')):
        o = ELFFile(io.BytesIO(path.read_bytes()))
        st = o.get_section_by_name('.symtab')
        frames = o.get_section_by_name('.eh_frame').data()
        pcs = {}
        for x in o.get_section_by_name('.rela.eh_frame').iter_relocations():
            if (x['r_info_type'], x['r_addend']) == (2, 0):
                sym = st.get_symbol(x['r_info_sym'])
                if sym['st_value'] == 0:
                    pcs.setdefault(sym['st_shndx'], []).append(x['r_offset'])
        for s in st.iter_symbols():
            if s.name.startswith('anon.') and isinstance(s['st_shndx'], int) and s['st_size'] == 1:
                sec = o.get_section(s['st_shndx'])
                sections[s.name] = sec.data()[s['st_value']:s['st_value']+1]
            if s['st_info']['type'] != 'STT_FUNC' or not (
                    'TwapOrder' in s.name or 'serialize_field' in s.name):
                continue
            ix = s['st_shndx']
            sec = o.get_section(ix)
            b = sec.data()
            if sha(b) not in expected:
                continue
            if sec.name != '.text.'+s.name:
                continue  # merged TwapOrder alias
            check(s['st_value'] == 0 and len(b) == s['st_size'] and
                  sec.name == '.text.'+s.name and s.name not in funcs, 'STT_FUNC')
            rel = o.get_section_by_name('.rela'+sec.name)
            check(rel['sh_info'] == ix, 'relocation section')
            rows = []
            for r in rel.iter_relocations():
                sym = st.get_symbol(r['r_info_sym'])
                j = sym['st_shndx']
                name = sym.name
                lit = None
                if isinstance(j, int):
                    dest = o.get_section(j)
                    check(sym['st_value'] == 0, 'nonzero symbol base')
                    if r['r_info_type'] == 2:
                        check(dest.name.startswith('.rodata'), 'data section')
                        lit = dest.data()
                    else:
                        name = name or dest.name.removeprefix('.text.')
                rows.append((r['r_offset'], r['r_info_type'], r['r_addend'], name, lit))
            pc, = pcs[ix]
            f = pc-8
            c = pc-4-word(frames, pc-4)
            check(0 <= c < f and word(frames, pc) == 0 and word(frames, pc+4) == len(b),
                  'object FDE')
            funcs[s.name] = (b, rows, frames[c:c+4+word(frames, c)], frames[f:f+4+word(frames, f)])
    result = {}
    for name, (b, rows, cie, fde) in sorted(funcs.items()):
        rows = [(i, k, d, n, sections[n] if k == 2 and lit is None else lit)
                for i, k, d, n, lit in rows]
        result[name] = (b, rows, cie, fde)
    return result


def build(expected):
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--bin', 'named', '-j4',
               '--offline', '--locked', '--target-dir', tmp, '--manifest-path',
               str(TWAP / 'harness/Cargo.toml'), '--', '-Cmetadata=twap']
        subprocess.run(cmd, env=dict(os.environ, RUSTFLAGS='-C save-temps'), check=True)
        return extract(Path(tmp), expected)


def assign(funcs, records):
    out = {}
    for a in STARTS:
        r, raw = records[a]
        # Two E/S programs are identical before the field-name relocation.
        key = {0x5aaf910: b'E', 0x5aafe20: b'S'}.get(a)
        candidates = [name for name, (b, rows, _, _) in funcs.items() if raw == b
                      and (not key or rows[0][4] == key)]
        check(candidates, f'no compiled body {a:#x}')
        name = min(candidates)
        rows = funcs[name][1]
        check([(i, k, d, 4) for i, k, d, _, _ in rows] ==
              [(m['offset'], m['kind'], m['addend'], m['width']) for m in r['relocations']],
              'original relocation shape')
        out[a] = name
    check(set(funcs) == set(out.values()) and len(funcs) == 12, 'unexpected duplicate')
    return out


def literals(t):
    # Context anchors select one occurrence per key in the upper writer pool.
    base, data = t.sections['.rodata']
    result = {}
    for context, start, fields in [
        (b'BBidAAskLocalSandbox', 0, {0: b'B', 4: b'A'}),
        (b'TtPpcMmlyovEnabled', 0, {0: b'T', 1: b't'}),
        (b'_untiluiunjailSelf', 6, {0: b'u'}),
        (b'OrdersneESPctPxrRazdsptuple', 5,
         {0: b's', 3: b'E', 4: b'S', 10: b'r', 11: b'R', 12: b'a', 13: b'z',
          14: b'd', 15: b'sp'}),
        (b'MapLtvpReserveIndex', 6, {0: b'p'}),
    ]:
        anchor = data.rfind(context)
        check(anchor >= 0, 'rodata anchor')
        for delta, key in fields.items():
            addr = base+anchor+start+delta
            check(t.read('.rodata', addr, len(key)) == key, 'pool literal')
            result[key] = addr
    return result


def relocate(a, raw, rows, symbols, links, pool):
    out = bytearray(raw)
    proofs = []
    owned = a in (0x5a0e240, 0x5a0e610, 0x5aadc20, 0x5aad830, 0x5ab02c0,
                  0x5aaf290, 0x5aaff60)
    writers = {'write_map_len': (0x57ce100, 0x57cdfd0),
               'write_array_len': (0x57ceba0, 0x57cee80),
               'write_str': (0x57cf860, 0x57cf5d0),
               'write_uint': (0x57d00b0, 0x57cfd20)}
    nested = {symbols[va]: va for va in (0x5aadc20, 0x5aaea80, 0x5aad830, 0x5aafa10,
                                          0x5ab02c0, 0x5aae170)}
    for i, k, add, name, lit in rows:
        check(add == -4 and out[i:i+4] == bytes(4), 'unplaced RELA')
        if k == 2:
            check(raw[i-2] == 0x8d and raw[i-1] & 0xc7 == 5, 'literal LEA')
            role, dest = lit.decode(), pool[lit]
        elif k == 9:
            check('to_hex_raw' in name and raw[i-2:i] == b'\xff\x15', 'GOT call')
            role = 'hex'
            dest, = [x for x in links if links[x] == role]
        else:
            check(k == 4 and raw[i-1] == 0xe8, 'PLT call')
            if name in nested:
                role, dest = 'field', nested[name]
            else:
                role, = [r for r in set(links.values()) if r in name]
                dest, = [x for x, r in links.items() if role == r and
                         (r not in writers or writers[r][owned] == x)]
        struct.pack_into('<i', out, i, dest+add-(a+i))
        proofs.append(f'{i:x}/{k}/{role}/{dest:x}')
    return bytes(out), proofs


def equal(actual, expected):
    check(actual == expected, 'comparison')


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError('accepted corruption')


def flip(b, i):
    return b[:i]+bytes([b[i] ^ 1])+b[i+1:]


def unwind(t, a, cie, fde):
    f = t.frames[a]
    p, c = f['fde'], f['cie']
    check(f['lsda'] is None and len(cie) == 24 and cie[9:12] == b'zR\0', 'CIE kind')
    equal(cie, t.read('.eh_frame', c, len(cie)))
    out = bytearray(fde)
    struct.pack_into('<Ii', out, 4, p+4-c, a-(p+8))
    ref = t.read('.eh_frame', p, len(out))
    equal(out, ref)
    print(f'  FDE {p:#x} {out.hex()}')
    for i in (4, 8, 12, len(out)-1):
        reject(equal, flip(bytes(out), i), ref)
    return len(out)


def callers(t):
    # The four distinct incoming calls separate identical order writer aliases.
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, sites in [
        (0x52825b0, {0x3d0: 0x5a0df20}), (0x52d2740, {0x3d0: 0x5a0e9e0}),
        (0x5317b70, {0x138: 0x5a0e240}), (0x53197d0, {0x138: 0x5a0e610}),
        (0x5a0bcd0, {0xc8: 0x5aadc20, 0x1c4: 0x5aaf290, 0x1d9: 0x5aaff60}),
        (0x5a0c010, {0xde: 0x5aaea80, 0x1c4: 0x5aaf910, 0x1d9: 0x5aafe20}),
    ]:
        b = t.code(a)
        calls = {pc-a: int(arg, 16) for pc, n, op, arg in cs.disasm_lite(b, a)
                 if op == 'call' and n == 5 and arg.startswith('0x')}
        for delta, dest in sites.items():
            check(calls[delta] == dest, 'caller')
            print(f'caller {a:#x}..{a+len(b):#x} +{delta:#x} -> {dest:#x}')


def verify(t, records, funcs):
    callers(t)
    links, pool = bindings(t), literals(t)
    names = assign(funcs, records)
    blob = bytearray()
    positions = {}
    total = raw_equal = fields = cfi = controls = 0
    cies = set()
    for a in STARTS:
        b, rows, cie, fde = funcs[names[a]]
        ref = t.code(a)
        placed, proofs = relocate(a, b, rows, names, links, pool)
        if placed != ref:
            raise ValueError(f'{a:#x} mismatch '+str([hex(i) for i in range(len(b)) if placed[i]!=ref[i]]))
        count = sum(x == y for x, y in zip(b, ref, strict=True))
        print(f'{a:#x}..{a+len(b):#x} raw {count}/{len(b)} {sha(b)} placed {sha(placed)}')
        print('  RELA', *proofs)
        cfi += unwind(t, a, cie, fde)
        cies.add((t.frames[a]['cie'], cie))
        for i, *_ in rows:
            reject(equal, flip(placed, i), ref)
        reject(equal, placed[:-1], ref)
        reject(equal, flip(placed, 0), ref)
        reject(equal, relocate(a, b, rows[:-1], names, links, pool)[0], ref)
        reject(relocate, a, b, [(rows[0][0], rows[0][1], -3, *rows[0][3:])]+rows[1:],
               names, links, pool)
        controls += 8+len(rows)
        total += len(b)
        raw_equal += count
        fields += len(rows)
        positions[a] = len(blob)
        blob.extend(placed)
    (c, cie), = cies
    print(f'shared CIE {c:#x} {cie.hex()}')
    for a, x, y in [(0x5aaea80, b'A', b'B'), (0x5aaf910, b'E', b'S'),
                    (0x5a0df20, b't', b'T')]:
        b, rows, _, _ = funcs[names[a]]
        bad = dict(pool)
        bad[x], bad[y] = pool[y], pool[x]
        reject(equal, relocate(a, b, rows, names, links, bad)[0], t.code(a))
        controls += 1
    print(f'{len(funcs)} source sections, {len(positions)} FDEs, raw {raw_equal}/{total}, '
          f'{fields} RELAs, placed {total}/{total}, CFI records {cfi}+{len(cie)}, '
          f'{controls} rejected controls, SHA256 {sha(blob)}')
    return bytes(blob), positions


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
                                  'object symbols, external callers, ELF slots and literal pools')
        check(row == new or (register and row == old), 'unrelated row change')
        changes[old['id']] = new
    check(len(changes) == len(STARTS), 'registry count')
    if register:
        (HERE / 'placed.bin').write_bytes(blob)
        pins = json.loads((ROOT / byte_windows_io.REGISTRY).read_text())['evidence_sha256']
        for name in ('placed.bin', 'verify.py', 'README.md', 'offline.log'):
            pins[f'{rel}/{name}'] = sha((HERE / name).read_bytes())
        byte_windows_io.replace_windows(ROOT, changes, pins)
    equal((HERE / 'placed.bin').read_bytes(), blob)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--register', action='store_true')
    parser.add_argument('--objects', nargs=2, type=Path, help='reuse two separate save-temps target dirs')
    args = parser.parse_args()
    t = Target()
    print('RE-006 #3915 TWAP', SHA, sys.version.split()[0], elftools.__version__, capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    records = {a: prior(t, TWAP if i < 7 else WAVE, a) for i, a in enumerate(STARTS)}
    expected = {sha(b) for _, b in records.values()}
    if args.objects:
        first, second = args.objects
        check(first.resolve() != second.resolve(), 'distinct builds')
        funcs = extract(first, expected)
        equal(funcs, extract(second, expected))
    else:
        funcs = build(expected)
        equal(funcs, build(expected))
    blob, offsets = verify(t, records, funcs)
    sys.stdout.flush()
    registry(t, records, blob, offsets, args.register)


if __name__ == '__main__':
    main()
