"""RE-001 #3929. Check three EvmTxHash references in their actual callers."""
from pathlib import Path
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
sys.path.insert(0, str(ITEMS / 'RE-001-node115-staking-validator-set-json'))
from replay import base, frame, frames, resolve, sha
import closure
from hip3 import compare

# DelayedAction, enum, map visitor, discriminant, Broadcaster and EvmTxHash.
BANDS = [
    (0x18edd30, 0x17b3f50, 0x22dee70, 0x1b74c90, 0x17bf4a0, 0x17f7c60),
    (0x31ed0f0, 0x2f39250, 0x3bd2c00, 0x3126b40, 0x2f660a0, 0x2f71f60),
    (0x4acfff0, 0x478fcd0, 0x5472380, 0x4ad6880, 0x479cce0, 0x47aaa80),
]
VISITORS = {band[2] for band in BANDS}
NEW = VISITORS | {0x2f71f60}


def functions(label):
    folder = Path('work/broadcaster12') / label / 'target/release/deps'
    return {f[0]: (obj, f)
            for path in sorted(folder.glob('*.action_wire_evm_newtype_115-*.rcgu.o.rcgu.o'))
            for obj in [base.Obj(path)] for f in obj.funcs}


def incoming(t, graph, parent, child, count):
    if not (graph.referrers(child) == {parent}):
        raise AssertionError()
    sites = sorted(pc for b, kind, pc in graph.sites[parent] if b == child and kind == 'call')
    if not (len(sites) == count):
        raise AssertionError()
    for pc in sites:
        if not (parent <= pc <= t.fde[parent]-5 and t.read(pc, 1) == b'\xe8'):
            raise AssertionError()
        if not (resolve(t, pc+1) == child != resolve(t, pc+2)):
            raise AssertionError()
    return [[hex(pc), t.read(pc, 5).hex()] for pc in sites]


def ancestry(t, graph, outer, parent, a):
    if not (t.fde[outer] == outer + 9824):
        raise AssertionError()
    names = {}
    for literal in (b'struct DelayedAction with 6 elements', b'broadcaster'):
        hits = []
        for b, k, pc in graph.sites[outer]:
            if k != 'ref':
                continue
            dest = t.rel.get(b, b)
            if t.read(dest, len(literal)) == literal:
                if not (resolve(t, pc+3) == b and t.read(dest+1, len(literal)) != literal):
                    raise AssertionError()
                hits.append([hex(pc), hex(b), hex(dest), t.read(pc, 7).hex()])
        if not (hits):
            raise AssertionError()
        names[literal.decode()] = sorted(hits)
    return dict(envelope=hex(outer), end=hex(t.fde[outer]), names=names,
                enum_calls=incoming(t, graph, outer, parent, 2),
                visitor_call=incoming(t, graph, parent, a, 1))


def bound(t, a, f):
    """Under the mask a changed rel32 still compares equal. Check each destination."""
    src = f[1]
    dst = t.read(a, len(src))
    masks = base.rows_for(f)
    def qualified(body):
        return base.byte_progress.compare(src, body, masks)['relocation_qualified']
    if not (qualified(dst) and not qualified(t.read(a+1, len(src)))):
        raise AssertionError()
    if not (a+1 not in t.fde and t.fde[a] == a+len(src)):
        raise AssertionError()
    if not (not qualified(bytes([dst[0]^1])+dst[1:])):
        raise AssertionError()
    fields = {}
    for x, k, _, add in f[2]:
        if not (k in (2, 4) and add == -4):
            raise AssertionError()
        dest = resolve(t, a+x)
        mutated = dst[:x]+bytes([dst[x]^1])+dst[x+1:]
        if not (qualified(mutated) and a+x+4+struct.unpack_from('<i', mutated, x)[0] != dest):
            raise AssertionError()
        fields[x] = hex(dest)
    return fields


def payload(t, funcs, a, pair):
    obj, f = pair
    fields = bound(t, a, f)
    result = dict(destinations=fields, children={})
    for x, k, sym, _ in f[2]:
        b = resolve(t, a+x)
        i = sym['st_shndx']
        if k == 4:
            if not (b in t.fde and t.read(a+x-1, 1) == b'\xe8'):
                raise AssertionError()
            result['children'][hex(b)] = compare(t, b, funcs[sym.name])
        elif b in t.rel:
            if not (sym['st_size'] == 24 and t.read(b, 24) == obj.bytes(i)):
                raise AssertionError()
            if not (struct.unpack('<QQ', t.read(b+8, 16)) == (27, 37)):
                raise AssertionError()
            (ptr,) = obj.relocs[i].items()
            off, (kind, s, d) = ptr
            if not ((off, kind, d) == (0, 1, 0)):
                raise AssertionError()
            text = obj.bytes(s['st_shndx'])[s['st_value']:s['st_value']+27]
            if not (text == t.read(t.rel[b], 27) == b'failed to fill whole buffer'):
                raise AssertionError()
            if not (t.read(t.rel[b]+1, 27) != text):
                raise AssertionError()
            result['eof'] = [hex(b), hex(t.rel[b]), text.decode()]
        else:
            rows = sorted(obj.relocs[i].items())
            if not (len(rows) == 18):
                raise AssertionError()
            labels = []
            for j, (off, (kind, s, d)) in enumerate(rows):
                if not ((off, kind, s['st_shndx']) == (4*j, 2, f[3])):
                    raise AssertionError()
                label = s['st_value'] + d - off - f[4]
                if not (0 <= label < len(f[1])):
                    raise AssertionError()
                if not (a+label == b+struct.unpack('<i', t.read(b+off, 4))[0]):
                    raise AssertionError()
                labels.append(label)
            result['switch'] = [hex(b), labels, t.read(b, 72).hex()]
    if not (len(result['children']) == 2 and 'eof' in result and 'switch' in result):
        raise AssertionError()
    return result


def run(t, graph, programs, label):
    funcs = functions(label)
    (pair,) = [p for s, p in funcs.items() if 'visit_enum::<rmp_serde::decode::VariantAccess'
               in base.demangle([s])[0] and 'DelayedActionBroadcaster' in s]
    (enum,) = [p for s, p in funcs.items() if 'deserialize_enum' in s and 'DelayedActionBroadcaster' in s]
    obj, f = pair
    if not ([(x,k) for x,k,_,_ in f[2]] == [(22,4),(47,2),(63,4),(163,2),(179,4)]):
        raise AssertionError()
    if not (any(k == 4 and s.name == f[0] for _, k, s, _ in enum[1][2])):
        raise AssertionError()
    if not (len(f[1]) == 271):
        raise AssertionError()
    if not (all(t.fde[v] == graph.end[v] for band in BANDS for v in band)):
        raise AssertionError()
    copies = [a for a in t.bylen[271] if base.byte_progress.compare(
        f[1], t.read(a,271), base.rows_for(f))['relocation_qualified']]
    if not (set(copies) == VISITORS):
        raise AssertionError()
    records, selected = {}, {}
    for outer, parent, a, key, user, evm in BANDS:
        info = ancestry(t, graph, outer, parent, a)
        info['parent'] = compare(t, parent, enum)
        if not (info['parent']['result'] == 'extent mismatch'):
            raise AssertionError()
        info['destinations'] = bound(t, a, f)
        info['visitor'] = compare(t, a, pair)
        if not (info['visitor']['result'] == 'qualified' and frame(pair) == programs[a]):
            raise AssertionError()
        selected[a] = f
        _, bad, text = base.operand_check(t, obj, f, a)
        if not (not bad and text == [b'Broadcaster', b'EvmTxHash']):
            raise AssertionError()
        info['names_at_visitor'] = [s.decode() for s in text]
        for off, length in [(47,11),(163,9)]:
            if not (t.read(a+off+4, 8) == b'\x48\x89\xe7\xb9'+struct.pack('<I',length)):
                raise AssertionError()
        if not (not graph.indirect[a]):
            raise AssertionError()
        children = {}
        for (x, k, s, _), dest in zip(f[2][::2], (key,user,evm), strict=True):
            if not (resolve(t, a+x) == dest and (dest,'call',a+x-1) in map(tuple,graph.sites[a])):
                raise AssertionError()
            child = funcs[s.name]
            r = compare(t, dest, child)
            if dest == 0x17f7c60:
                if not (r['result'] == 'extent mismatch' and r['length'] == 608):
                    raise AssertionError()
            else:
                if not (r['result'] == 'qualified' and frame(child) == programs[dest]):
                    raise AssertionError()
                if dest != key:
                    r['data'] = payload(t, funcs, dest, child)
                if dest in NEW:
                    selected[dest] = child[1]
            children[hex(dest)] = r
        if not ('FieldVisitor' in children[hex(key)]['symbol']):
            raise AssertionError()
        if not ('::Broadcaster as ' in children[hex(user)]['symbol']):
            raise AssertionError()
        if not ('::EvmTxHash as ' in children[hex(evm)]['symbol']):
            raise AssertionError()
        info['children'] = children
        records[hex(a)] = info
    if not (set(selected) == NEW):
        raise AssertionError()
    blob, windows = b'', []
    for a, fn in sorted(selected.items()):
        src = fn[1]
        target = t.read(a, len(src))
        masks = base.rows_for(fn)
        r = base.byte_progress.compare(src,target,masks)
        if not (r['relocation_qualified'] and not r['raw_equal']):
            raise AssertionError()
        desc = ('DelayedActionBroadcaster::visit_enum (rmp-serde VariantAccess)' if a in VISITORS
                else 'rmp-serde deserialize_newtype_struct (EvmTxHash)')
        windows.append(dict(start=a,end=t.fde[a],symbol=desc,source_symbol=base.demangle([fn[0]])[0],
            component='action-wire', dependency=None if a in VISITORS else 'vendored-crates',
            raw_equal_bytes=r['raw_equal_bytes'], body_sha256=sha(src),
            target_body_sha256=sha(target), relocations=masks, offset=len(blob), comparison=r))
        blob += src
    return dict(target_sha256=base.SHA, records=records, frames={hex(k):v for k,v in programs.items()},
                windows=windows, windows_total=len(windows), bytes_total=len(blob),
                raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows)), blob


def main():
    if not __debug__:
        raise RuntimeError('replay requires assertions')
    t = base.Target()
    closure.WORK.mkdir(parents=True, exist_ok=True)
    graph = closure.Graph(t.raw, '--cache' in sys.argv)
    sizes = {a:t.fde[a]-a for band in BANDS for a in band[2:] if a != 0x17f7c60}
    programs = frames.read('artifacts/node/115/hl-node', sizes)
    doc, blob = run(t, graph, programs, 'a')
    if not ((doc, blob) == run(t, graph, programs, 'b')):
        raise AssertionError()
    for name, out in [('census.json',(json.dumps(doc,sort_keys=True,indent=1)+'\n').encode()),
                      ('bodies.bin',blob)]:
        path = HERE/name
        if '--write' in sys.argv:
            path.write_bytes(out)
        if not (path.read_bytes() == out):
            raise AssertionError()
    base.HERE = HERE
    base.verify()


if __name__ == '__main__':
    main()
