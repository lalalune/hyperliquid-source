"""RE-005 #3907. Rebuild two final FDEs without trimming object padding."""
import argparse
import hashlib
import json
import mmap
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/i3907-pair-b'
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CASES = [
    ('proof-block', 'block.rs', 4, 0x282daa0, 0x27073ff, 'e8'),
    ('signed-bundle', 'bundle.rs', 16, 0x5b56660, 0x4e05081, '488d15'),
]
PROBE = '        #[inline(never)] pub fn capacity(v: &Vec<u8>) -> usize { v.capacity() }\n'
KEEP = '\n    std::hint::black_box(capacity as *const ());'


def check(ok, what):
    if not ok:
        raise ValueError(what)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def src(name):
    return HERE.parent / ('RE-005-node115-serialization-' + name)


def sources(packet, file, shifted):
    rpc = runpy.run_path(str(src('rpc-response/rebuild.py')))
    w6 = rpc['W6']
    fork = rpc['fork']() + '\n' + src('vote-triples/tuple.rs').read_text()
    signed = (w6 / 'signed_wrap.rs').read_text()
    if file == 'block.rs':
        signed = signed.replace('    fn decode', '    #[inline(always)]\n    fn decode')
    app = (src(packet) / file).read_text()
    if shifted:
        end, use = '    }\n}\n', '    use consensus::client_block::*;'
        check(app.count(end) == app.count(use) == 1, 'probe site')
        app = app.replace(end, PROBE + end).replace(use, use + KEEP)
    return {'jem_shim.rs': (w6 / 'jem_shim.rs').read_text(), 'bincode_fork.rs': fork,
            'signed_wrap.rs': signed, file: app}


def build(out, packet, file, units, shifted):
    def rust(*args):
        subprocess.run(['rustc', '-Copt-level=3', '-Coverflow-checks=yes',
                        '-Csymbol-mangling-version=v0', *args], check=True, cwd=out)
    inputs = sources(packet, file, shifted)
    for name, text in inputs.items():
        (out / name).write_text(text)
    libs = []
    for name in ('jem_shim', 'bincode_fork', 'signed_wrap'):
        edition = '2024' if name == 'jem_shim' else '2021'
        rust('--edition=' + edition, '--crate-type=rlib', '-Cembed-bitcode=yes',
             '-Ccodegen-units=1', *libs[2:4], name + '.rs')
        libs += ['--extern', f'{name}=lib{name}.rlib']
    rust('--edition=2021', '--emit=obj', '--crate-name=node', '-Clto=thin',
         f'-Ccodegen-units={units}', '-Adead_code', *libs, file)
    return {k: sha(v.encode()) for k, v in inputs.items()}


def u32(b, pos):
    return struct.unpack_from('<I', b, pos)[0]


def string(b, pos):
    if isinstance(pos, bool) or not 0 <= pos < len(b):
        raise ValueError("string position out of range: %r" % (pos,))
    return b[pos:b.index(b'\0', pos)].decode()


class Elf:
    """Only the little-endian ELF64 section and RELA layouts used by these inputs."""
    def __init__(self, data, kind):
        self.data = data
        check(data[:6] == b'\x7fELF\x02\x01' and u32(data, 16) == kind + (62 << 16), 'ELF')
        start, = struct.unpack_from('<Q', data, 40)
        size, count, strings = struct.unpack_from('<HHH', data, 58)
        check(size == 64, 'section headers')
        self.sh = [struct.unpack_from('<II4QIIQQ', data, start + i*64) for i in range(count)]
        names = [string(self.section(strings), s[0]) for s in self.sh]
        self.names = names
        self.index = {name: i for i, name in enumerate(names)}

    def section(self, i):
        pos, size = self.sh[i][4:6]
        return self.data[pos:pos+size]

    def at(self, name, va, count):
        base, off, size = self.sh[self.index[name]][3:6]
        check(base <= va and va + count <= base + size, name + ' extent')
        return self.data[off+va-base:off+va-base+count]

    def rel(self, name):
        idx = self.index['.rela' + name]
        sym, target = self.sh[idx][6:8]
        check(target == self.index[name], 'relocation parent')
        strings = self.section(self.sh[sym][6])
        for pos, info, add in struct.iter_unpack('<QQq', self.section(idx)):
            off, _, _, sec, value, _ = struct.unpack_from('<IBBHQQ', self.section(sym), (info >> 32)*24)
            check(value == 0, 'symbol offset')
            yield (pos, info & 0xffffffff, add, string(strings, off) or self.names[sec])


def target(t, row, va, caller, opcode):
    size = row['size']
    f, c, ls = [int(row[k], 16) for k in ('fde', 'cie_va', 'lsda_va')]
    base = t.sh[t.index['.eh_frame_hdr']][3]
    h = t.at('.eh_frame_hdr', base, 12)
    check(h[:4] == bytes.fromhex('011b033b') and base+4+u32(h, 4) == t.sh[t.index['.eh_frame']][3], 'header')
    lo, hi = 0, u32(h, 8)
    while lo < hi:
        mid = (lo + hi)//2
        pc, = struct.unpack('<i', t.at('.eh_frame_hdr', base + 12 + 8*mid, 4))
        if base + pc < va:
            lo = mid + 1
        else:
            hi = mid
    entry = base + 12 + 8*lo
    pair = t.at('.eh_frame_hdr', entry, 8)
    check(pair == struct.pack('<ii', va-base, f-base), 'FDE index')
    op = bytes.fromhex(opcode)
    ref = t.at('.text', caller, len(op)+4)
    check(ref == op + struct.pack('<i', va-caller-len(ref)), 'caller xref')
    body = t.at('.text', va, size)
    check(sha(body) == row['target_sha256'], 'target hash')
    check(u32(t.at('.eh_frame', f, 4), 0) == 80 and u32(t.at('.eh_frame', c, 4), 0) == 28,
          'linked record lengths')
    slot = 0x64efa28
    rel, = [r for r in struct.iter_unpack('<QQq', t.section(t.index['.rela.dyn'])) if r[0] == slot]
    check(rel == (slot, 8, 0x5cad7b0), 'personality RELATIVE')
    return dict(start=hex(va), size=size, body=body.hex(), xref=[hex(caller), ref.hex()],
                index=[hex(entry), pair.hex()], fde_va=hex(f), cie_va=hex(c), lsda_va=hex(ls),
                fde=t.at('.eh_frame', f, 84).hex(), cie=t.at('.eh_frame', c, 32).hex(),
                lsda=t.at('.gcc_except_table', ls, 40).hex(), personality_rela=list(rel))


def extract(out, row, inputs, shifted):
    text = '.text.' + row['symbol']
    ls = '.gcc_except_table.' + row['symbol']
    obj, = [o for o in (Elf(p.read_bytes(), 1) for p in out.glob('*.o')) if text in o.index]
    code = obj.section(obj.index[text])
    check(sha(code) == row['source_sha256'], 'prior compiler body')
    frame = obj.section(obj.index['.eh_frame'])
    rel = list(obj.rel('.eh_frame'))
    f, = [p-8 for p, _, _, name in rel if name == text]
    c = f + 4 - u32(frame, f+4)
    check(f+4+u32(frame, f) == len(frame) and len(frame) % 8 == 0, 'final FDE')
    probe = [r for r in rel if r[3].endswith('12client_block8capacity')]
    check(len(probe) == int(shifted), 'probe')
    if shifted:
        check(probe[0][:3] == (c-20+8, 2, 0) and u32(frame, c-20) == 16
              and u32(frame, c-8) == len(obj.section(obj.index[probe[0][3]])) == 4, 'probe FDE')
    fields = [r for r in rel if c <= r[0] < c+32 or f <= r[0]]
    check(fields == [(c+19, 2, 0, 'DW.ref.rust_eh_personality'), (f+8, 2, 0, text),
                     (f+17, 2, 0, ls)], 'CIE and FDE referents')
    check(list(obj.rel('.data.DW.ref.rust_eh_personality')) == [(0, 1, 0, 'rust_eh_personality')]
          and '.rela'+ls not in obj.index, 'personality and LSDA relocations')
    return dict(inputs=inputs, object_sha256=sha(obj.data), fde_offset=f, cie_offset=c,
                prelude=frame[:f].hex(), probe_rela=probe, eh_size=len(frame),
                fde=frame[f:].hex(), cie=frame[c:c+32].hex(),
                lsda=obj.section(obj.index[ls]).hex(), eh_rela=fields, body=code.hex(),
                text_rela=list(obj.rel(text)))


def compare(o, t, row):
    f, c, ls, va = [int(t[k], 16) for k in ('fde_va', 'cie_va', 'lsda_va', 'start')]
    code = bytearray.fromhex(o['body'])
    raw = bytes.fromhex(t['body'])
    counts = {'raw_code_equal': sum(a == b for a, b in zip(code, raw, strict=True))}
    for (p, kind, add, sym), r in zip(o['text_rela'], row['relocations'], strict=True):
        check((p, kind, add) == (r['offset'], r['type'], -4) and kind in (2, 4, 9)
              and sym.split('.llvm.')[0] == r['symbol'].split('.llvm.')[0] and u32(code, p) == 0, 'text RELA')
        struct.pack_into('<i', code, p, int(r['destination'], 16) + add - va - p)
    check(code == raw, 'placed code')
    counts['outside_fields_equal'] = len(code) - 4*len(o['text_rela'])
    cie, fde, table = [bytearray.fromhex(o[k]) for k in ('cie', 'fde', 'lsda')]
    check(u32(cie, 0) == 28 and cie[8:14] == b'\x01zPLR\0' and u32(cie, 19) == 0, 'CIE')
    check(u32(fde, 0) == len(fde)-4 and u32(fde, 12) == len(code) and fde[16] == 4, 'extent')
    check(u32(fde, 4) == o['fde_offset']+4-o['cie_offset'] and u32(fde, 8) == u32(fde, 17) == 0,
          'object pointers')
    check(table.hex() == t['lsda'], 'exception section')
    check(len(fde) == len(bytes.fromhex(t['fde'])), 'FDE length')
    counts['raw_fde_equal'] = sum(a == b for a, b in zip(fde, bytes.fromhex(t['fde']), strict=True))
    counts['raw_cie_equal'] = sum(a == b for a, b in zip(cie, bytes.fromhex(t['cie'])))
    # Resolve two PC32 FDE fields, the linked CIE back-distance and one CIE PC32 field.
    struct.pack_into('<i', cie, 19, 0x64efa28-c-19)
    struct.pack_into('<Ii', fde, 4, f+4-c, va-f-8)
    struct.pack_into('<i', fde, 17, ls-f-17)
    check(cie.hex() == t['cie'], 'placed CIE')
    check(fde.hex() == t['fde'], 'placed FDE')
    return dict(**counts, placed_code=len(code), placed_fde=len(fde), cfa=len(fde)-21,
                placed_cie=len(cie), exception_section=len(table))


def controls(new, old, t, row):
    def reject(candidate, reason):
        try:
            compare(candidate, t, row)
        except ValueError as e:
            check(str(e) == reason, f'unexpected rejection: {e}')
            return
        raise ValueError(f'accepted corruption: {reason}')

    reject(old, 'FDE length')
    mutations = [('fde', 0, 'extent'), ('fde', 4, 'object pointers'), ('fde', 12, 'extent'),
                 ('fde', 8, 'object pointers'), ('fde', 17, 'object pointers'), ('fde', 21, 'placed FDE'), ('fde', 83, 'placed FDE'),
                 ('cie', 19, 'CIE'), ('cie', 26, 'placed CIE'), ('lsda', 10, 'exception section'),
                 ('lsda', 36, 'exception section'), ('lsda', 39, 'exception section'), ('body', 0, 'placed code')]
    for key, offset, reason in mutations:
        b = bytearray.fromhex(new[key])
        b[offset] ^= 1
        reject(dict(new, **{key: b.hex()}), reason)
    return dict(baseline_rejection='FDE length', bit_flips_rejected=mutations)


def measure(node, case):
    packet, file, units, va, caller, op = case
    reg = json.loads((ROOT / 'research/byte-windows/fp-serialization.json').read_bytes())
    win, = [w for w in reg['windows'] if w['start'] == va and w['component'] == 'serialization']
    prior = win['prior_candidate']
    path = src(packet) / 'records.json'
    check(win['target'] == 'node115' and ROOT / prior['evidence'] == path, 'registry')
    row, = [r for r in json.loads(path.read_bytes())['rows'] if int(r['start'], 16) == va]
    check(win['end'] == va + row['size'] and row['target_sha256'] == win['target_body_sha256']
          and prior['source']['body_sha256'] == row['source_sha256'], 'registry hashes')
    t = target(node, row, va, caller, op)
    objects = []
    for shifted in (False, True):
        with tempfile.TemporaryDirectory(dir=WORK) as tmp:
            out = Path(tmp)
            inputs = build(out, packet, file, units, shifted)
            objects.append(extract(out, row, inputs, shifted))
    old, new = objects
    check(old['object_sha256'].startswith({'block.rs': 'b64d0b78c81896e2',
                                          'bundle.rs': '1c7d3193a906d907'}[file]), 'baseline object')
    i = 2*old['cie_offset']
    check(new['cie_offset'] == old['cie_offset'] + 20 and old['prelude'][:i] == new['prelude'][:i]
          and old['prelude'][i:] == new['prelude'][i+40:], 'bytes around inserted probe FDE')
    check(old['body'] == new['body'] and old['cie'] == new['cie'] and old['lsda'] == new['lsda']
          and new['fde_offset'] - old['fde_offset'] == 20
          and old['fde'][8:] == new['fde'][8:] + '00000000', 'baseline delta')
    return dict(id=win['id'], input_sha256=sha(path.read_bytes()), target=t,
                baseline=old, probe=new, comparison=compare(new, t, row),
                controls=controls(new, old, t, row))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--emit', action='store_true', help='emit fresh JSON to stdout')
    args = parser.parse_args()
    WORK.mkdir(parents=True, exist_ok=True)
    os.environ.update(TMPDIR=str(WORK), CARGO_BUILD_JOBS='1', CARGO_NET_OFFLINE='true')
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    version = subprocess.check_output(['rustc', '-Vv'], text=True)
    check('59807616e1fa2540724bfbac14d7976d7e4a3860' in version, 'rustc')
    with NODE.open('rb') as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as raw:
        check(sha(raw) == SHA, 'node digest')
        node = Elf(raw, 3)
        rows = [measure(node, case) for case in CASES]
    data = json.dumps(dict(node115=SHA, rustc=version, rows=rows), indent=2, sort_keys=True) + '\n'
    if args.emit:
        print(data, end='')
    else:
        check(data == (HERE/'records.json').read_text(), 'record replay')
        for r in rows:
            print(r['id'], r['comparison'])
            print('Rejected padded baseline and', len(r['controls']['bit_flips_rejected']), 'bit flips')
        print('PASS: both builds per decoder reproduced records.json', sha(data.encode()))


if __name__ == '__main__':
    main()
