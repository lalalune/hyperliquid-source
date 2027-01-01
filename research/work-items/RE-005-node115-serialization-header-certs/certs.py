"""RE-005 #3929, follow optional QC, timeout and cleanup from both header builds."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
BASE = ROOT/'research/work-items/RE-005-node115-serialization-header-vectors'
spec = importlib.util.spec_from_file_location('vectors', BASE/'vectors.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
h, three, check, sha = v.h, v.three, v.check, v.sha
original = v.sources
PATH = 'z_forks/bincode-fork/src/de/decoder.rs'


def build(out, lib, r, high, jem, baseline=False):
    def sources(upper, control):
        src, node = original(upper, control)
        # Set the source coordinate as a probe input. No changes to the refund operation.
        start = src.index('impl<R: Reader, C: Config> Decoder for DecoderImpl')
        end = src.index('pub trait Decode: Sized', start)
        unit = src[start:end]
        pos = unit.index('self.bytes_read -= n;', unit.index('fn unclaim_bytes_read'))
        (out/PATH).parent.mkdir(parents=True)
        (out/PATH).write_text('\n'*(92-unit[:pos].count('\n'))+unit)
        src = src[:start]+'include!("'+PATH+'");\n'+src[end:]
        if not upper:
            node = node.replace('fn main() {', 'fn main() { std::hint::black_box(support::append as *const ());')
            i = node.index('    #[inline(never)]', node.index('pub mod timeout'))
            j = node.index('    pub mod vecs', i)
            node = node[:i]+(HERE/'row.rs').read_text()+node[j:]
            if baseline:
                node = node.replace('Addr::decode(d)?.0.0', 'Inner::decode(d)?.0')
            i = node.index('            let n = usize::decode(d)?;', node.index('pub mod timeout'))
            j = node.index('            Ok(rows)', i)+len('            Ok(rows)')
            node = node[:i]+'            decode_vec_with(d, read)'+node[j:]
            check(node.count('fn from_vec(') == 2, 'vote map methods')
            node = node.replace('fn from_vec(', '#[inline] fn from_vec(')
        return src, node

    tc = h.TC
    if not high:
        td = out.parent/(out.name+'-support')
        td.mkdir()
        (td/'timeout.rs').write_bytes((tc/'timeout.rs').read_bytes())
        (td/'timed.rs').write_bytes((HERE/'timed.rs').read_bytes())
        h.TC = td
    v.sources = sources
    try:
        return v.build(out, lib, r, high, jem)
    finally:
        h.TC = tc
        v.sources = original


Q, TIME, DROP = 0x2e3c2e0, 0x2e3c6c0, 0x2c98b20
UQ, UTIME, UDROP = 0x5968d20, 0x5968f10, 0x59532f0
FREE, CLEAN, RESUME = 0x64df4a0, 0x64df4c0, 0x63f0a50
GOT = v.GOT | {0x64e4ff8: ('grow_one', 0x5962930),
               CLEAN: ('panic_in_cleanup', 0x1680cab), 0x64e88e0: ('driftsort_main', 0x4f3ada0)}
IMPORTS = {0x64df508: 'memcpy', 0x64df568: 'memmove', 0x64dfb50: 'memcmp'}
GRAPH = {
    0x232b370: [Q, 0x5eb1f5, 0x451270],
    TIME: [x[2] for x in h.tc['EDGES']],
    DROP: [FREE, 0x2448aa0, 0x247e180, FREE, 0x2c8ed50, RESUME, CLEAN],
    0x2935960: [0x2cd7d20, 0x2cd7ac0, 0x2cd7830],
    0x2cd7d20: [],
    0x2cd7830: [0x2cd7d90, 0x2cd7d90],
    0x232c8a0: [0x2cd7ac0, 0x64df480, 0x64e4ff8, FREE, 0x642e2a0, 0x64df848, 0x64df498, FREE, RESUME],
    0x5962930: [v.FINISH, 0x64df498],
    0x2319ad0: [],
    0x24d9a40: [0x64df508, 0x64df508, 0x64df568, 0x64df588, 0x64df498, FREE, 0x2489d40, RESUME],
    0x2489d40: [0x64df568, 0x64df508],
    0x26ca5e0: [0x64dfb50],
    0x2df8ec0: [FREE, 0x2448aa0],
    0x2c8ed50: [0x247e180, FREE],
    0x4e05180: [UQ, 0x917451, 0x451270],
    UQ: [0x5821250]*5+[0x5821430, 0x4de6470],
}
LITERALS = {0x451270: struct.pack('<IIII', 0, 0, 0, 1),
            0x5eb1f5: b'core::option::Option<node::consensus::types::Qc>',
            0x917451: b'core::option::Option<node::consensus::types::Qc>'}
# These are measured failures, excluded from the qualified set.
GAPS = {Q: 494, UTIME: 902, UDROP: 272, 0x4de6470: 138, 0x2cd7d90: 543,
        0x23a49e0: 402, 0x2448aa0: 938, 0x247e180: 849}


def imported(t, addr, name):
    (info,) = [k for a, k, d in struct.iter_unpack('<QQq', h.bundle['section'](t, '.rela.dyn'))
               if a == addr and d == 0]
    check(info & 0xffffffff == 6 and name == IMPORTS[addr], 'GLOB_DAT')
    start, = struct.unpack_from('<I', h.bundle['section'](t, '.dynsym'), (info >> 32)*24)
    check(h.bundle['section'](t, '.dynstr')[start:].split(b'\0', 1)[0] == name.encode(), 'dynamic name')
    return info >> 32


def gap(t, a, name, obj, sec, size):
    b = obj.section(sec)
    z = t.body(a, t.fdes[a]['range'])
    check(len(b) == size, 'candidate '+hex(a)+' '+str(len(b)))
    fields = list(h.bundle['relocations'](obj, sec))
    mismatch = None
    if len(b) == len(z):
        mask = {r['offset']+j for r in fields for j in range(r['width'])}
        mismatch = [k for k in range(len(b)) if k not in mask and b[k] != z[k]]
        check(mismatch, 'unexpected match')
    return dict(start=hex(a), symbol=name, size=len(b), target_size=len(z), target_sha256=sha(z),
                body=b.hex(), relocations=fields, fixed_differences=mismatch)


def trace(t, slots, built, r, high):
    rows = v.extend(t, slots, built, high, r)
    funcs = built[0]
    prior = {int(x['start'], 16): x for x in rows}
    refund, = [x['location'] for row in rows for x in row['relocations'] if 'location' in x]
    check(refund['object'] == refund['target'] == [PATH, 93, 13], 'Location')
    todo = [(int(x['destination'], 16), x['symbol']) for x in rows[0]['relocations']
            if x['role'] in ('2Qc', '7Timeout', '6option6Option', 'drop_in_place')]
    seen, gaps = {}, []
    for a, name in todo:
        name = name.removeprefix('.text.').removeprefix('unlikely.')
        if a in seen:
            check(seen[a] == name, 'inconsistent callee '+hex(a))
            continue
        seen[a] = name
        if a in prior:
            if a == v.FINISH:
                o, i = r.get(funcs, name)
                ref = prior[a]
                check(ref['body'] == o.section(i).hex(), 'shared finish body')
                fields = list(h.bundle['relocations'](o, i))
                check(fields == [{k: x[k] for k in fields[0]} for x in ref['relocations']], 'finish fields')
                frame = h.frame['extract_frame'](o, i)
                h.frame['verify_records'](dict(target=r.TARGET, windows=1, rows=[ref | frame]), t)
                rows[0]['finish_alias'] = dict(symbol=name, frame=frame)
            else:
                check(prior[a]['symbol'] == name, 'shared primitive '+hex(a))
            continue
        o, i = r.get(funcs, name)
        check(t.table[a] == t.fdes[a]['fde'], 'index')
        if a in GAPS:
            gaps.append(gap(t, a, name, o, i, GAPS[a]))
            continue
        b = o.section(i)
        check(len(b) == t.fdes[a]['range'], 'size')
        z = t.body(a, len(b))
        fields = list(h.bundle['relocations'](o, i))
        for x, (_, _, _, ref), dst in zip(fields, o.rel.get(i, []), GRAPH[a], strict=True):
            off, sym = x['offset'], x['symbol']
            check(x['addend'] == -4 and x['width'] == 4, 'operand')
            x['destination'] = hex(dst)
            if dst in IMPORTS or dst in GOT:
                op = z[off-3:off] == bytes.fromhex('488b2d') if dst == 0x64dfb50 else (
                    z[off-2:off] in (bytes.fromhex('ff15'), bytes.fromhex('ff25')))
                check(x['type'] == 9 and op, 'indirect')
                if dst in IMPORTS:
                    x['dynsym'] = imported(t, dst, sym)
                else:
                    role, target = GOT[dst]
                    check(role in sym and slots[dst] == target and target in t.fdes, 'GOT')
                    x['resolved'] = hex(target)
                    if dst == 0x64e4ff8:
                        todo.append((target, sym))
            elif dst == 0x642e2a0:
                check(x['type'] == 2 and z[off-3:off] == bytes.fromhex('488d3d'), 'refund lea')
                x['location'] = v.location(t, slots, funcs, o, ref, dst, r)
                check(x['location'] == refund, 'shared refund')
            elif dst in LITERALS:
                check(x['type'] == 2 and z[off-2] == 0x8d, 'literal reference')
                raw = three['symbol'](funcs, o, ref)[3]
                check(raw == LITERALS[dst] == r.va(t, dst, len(raw)), 'Option literal')
                x['literal'] = raw.hex()
            elif dst == RESUME:
                check(x['type'] == 4 and sym == '_Unwind_Resume' and z[off-1] == 0xe8, 'resume')
            else:
                if dst == 0x2935960:
                    check(x['type'] == 2 and '7timeout3row' in sym and z[off-3:off] == b'\x48\x8d\x15', 'row')
                else:
                    check(x['type'] == 4 and z[off-1] in (0xe8, 0xe9), 'direct')
                todo.append((dst, sym))
        rows.append(dict(start=hex(a), size=len(b), fde=hex(t.table[a]), body=b.hex(), sha256=sha(b),
                         symbol=name, target_sha256=sha(z), relocations=fields,
                         **h.frame['extract_frame'](o, i), **three['check_body'](a, b, z, fields)))
    return rows, gaps


def capture(t, slots, jem):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = Path(tmp)
        lib = v.placement(True).chrono(out)
        rows, gaps = {}, {}
        for high in (True, False):
            r = v.placement(high)
            built = build(out/str(high), lib, r, high, jem)
            positive, negative = trace(t, slots, built, r, high)
            for row in positive:
                a = int(row['start'], 16)
                check(a not in rows or rows[a] == row, 'twin disagreement')
                rows[a] = row
            for row in negative:
                a = int(row['start'], 16)
                check(a not in gaps, 'duplicate gap')
                gaps[a] = row
        check(GRAPH.keys() <= rows.keys() and gaps.keys() == GAPS.keys(), 'closure')
        check(len(rows) == 23+len(GRAPH) and not rows.keys() & gaps.keys(), 'counts')
        control = build(out/'inner', lib, r, False, jem, True)
        negative = v.extend(t, slots, control, False, r)
        root = next(x for x in negative[0]['relocations'] if x['role'] == '7Timeout')
        obj, sec = r.get(control[0], root['symbol'])
        check(obj.section(sec).hex() == rows[TIME]['body'], 'control timeout')
        ref, = [x for x in h.bundle['relocations'](obj, sec) if x['offset'] == 284]
        obj, sec = r.get(control[0], ref['symbol'])
        wrong = gap(t, 0x2935960, ref['symbol'], obj, sec, 367)
        return dict(target=r.TARGET, windows=len(rows), rows=list(rows.values()),
                    rejected=list(gaps.values()), inner_only=wrong)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    buf = (ROOT/h.TARGET).read_bytes()
    check(sha(buf) == h.SHA, 'target')
    print('Linux x86-64 node #115', h.SHA)
    t = h.frame['Target'](buf)
    slots = {a: d for a, k, d in struct.iter_unpack('<QQq', h.bundle['section'](t, '.rela.dyn')) if k == 8}
    jem = v.placement(True).wide.allocator(ROOT/'work/serialization-joint-allocator')
    rec = capture(t, slots, jem)
    check(rec == capture(t, slots, jem), 'repeat build')
    print('frames', h.frame['verify_records'](rec, t))
    rows = rec['rows']
    for row in rows:
        b = bytes.fromhex(row['body'])
        three['controls'](t, row, b)
        print(row['start'], hex(int(row['start'], 16)+len(b)), row['raw_equal_bytes'], len(b),
              row['non_relocation_bytes'], len(row['relocations']))
    print('size raw fixed fields hashes', *(sum(row[k] for row in rows) for k in
          ('size', 'raw_equal_bytes', 'non_relocation_bytes')), sum(len(row['relocations']) for row in rows),
          len({row['sha256'] for row in rows}))
    for x in rec['rejected']+[rec['inner_only']]:
        diff = x['fixed_differences']
        print('reject', x['start'], x['size'], x['target_size'], len(diff) if diff else 'extent')
    raw = (json.dumps(rec, indent=1, sort_keys=True)+'\n').encode()
    path = HERE/'records.json'
    if args.write:
        path.write_bytes(raw)
    check(path.read_bytes() == raw, 'record drift')
    print(sha(raw), path.name)


if __name__ == '__main__':
    main()
