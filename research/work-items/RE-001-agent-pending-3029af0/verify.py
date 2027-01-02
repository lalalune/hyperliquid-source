"""RE-001 #3914. Resolve the fifth AgentTracker map on the 0x315a860 path."""
from pathlib import Path
import sys
import json
import struct

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-001-agent-seq-180fd00')
from check import c, edge, fde_extents, helper, imports, objects, relocs, resolve, select, sha, unwind

GOT = {0x64df4a0: 0x635de30, 0x64df520: 0x1681da0, 0x64df4c0: 0x1680cab}
LOCS = {0x647a820: (2489, 9), 0x647a910: (169, 43),
        0x649e8b8: (2489, 9), 0x649ea60: (169, 43)}


def dest(t, a, x):
    return a+x+4+int.from_bytes(t.read(a+x, 4), 'little', signed=True)


def drop_pair(objs):
    [pair] = [(o, f) for o in objs for f in o.funcs
              if 'AgentTracker' in f[0] and 'drop_in_place' in f[0]
              and c.demangle([f[0]])[0] == 'core::ptr::drop_in_place::<seq::AgentTracker>']
    return pair


def helper_frame(t, obj, fn, frame):
    if frame.get('lsda'):
        return unwind(t, obj, fn, frame)
    [(i, pos)] = [(i, off) for i, s in enumerate(obj.sections) if s.name == '.eh_frame'
                  for off, (kind, sym, add) in obj.relocs[i].items()
                  if kind == 2 and sym['st_shndx'] == fn[3] and add == fn[4]]
    eh = obj.bytes(i)
    end = pos - 4 + struct.unpack_from('<I', eh, pos - 8)[0]
    base = frame['fde']
    n = 4 + int.from_bytes(t.read(base, 4), 'little')
    if not (end >= pos+9 and n >= 17):
        raise AssertionError()
    if not (eh[pos+4:pos+9] == t.read(base+12, 5) == struct.pack('<IB', len(fn[1]), 0)):
        raise AssertionError()
    if not (not any(pos < p < end for p in obj.relocs[i])):
        raise AssertionError()
    code, original = eh[pos+9:end], t.read(base+17, n-17)
    if not (code == original):
        raise AssertionError()
    return dict(frame, lsda_hex='', cfi_hex=original.hex(), extra_source_nops=len(code)-len(original))


def direct_helpers(t, frames, objs, pairs, reader, visitor):
    # Resolve each source edge independently. Repeated target addresses must
    # denote the same compiled function across both caller bodies.
    helpers, calls, metadata = {}, {}, {}
    for a, expected in [(reader, 33), (visitor, 14)]:
        obj, fn = pairs[a]
        targets = {}
        for x, k, s, d in fn[2]:
            if k != 4:
                continue
            if not (d == -4):
                raise AssertionError()
            addr = dest(t, a, x)
            if addr == 0x63f0a50:
                if not (s.name == '_Unwind_Resume'):
                    raise AssertionError()
                continue
            if not (addr in frames and frames[addr]['end'] == t.fde[addr]):
                raise AssertionError()
            g = resolve(objs, obj, s)
            rec = helper(t, addr, g)
            if not (rec['source_size'] == rec['target_size']):
                raise AssertionError()
            if not (helpers.setdefault(hex(addr), rec) == rec):
                raise AssertionError()
            if hex(addr) not in metadata:
                [owner] = [o for o in objs if any(item is g for item in o.funcs)]
                cf = helper_frame(t, owner, g, frames[addr])
                if not (cf["extra_source_nops"] == 0):
                    raise AssertionError()
                counts, bad, _ = c.operand_check(t, owner, g, addr)
                if not (not bad):
                    raise AssertionError()
                metadata[hex(addr)] = dict(frame=cf, operands=counts, relocations=relocs(g))
            targets.setdefault(hex(addr), []).append(x)
        if not (len(targets) == expected):
            raise AssertionError()
        calls[hex(a)] = targets

    missing = {int(a, 16): v['non_relocation_difference_offsets']
               for a, v in helpers.items() if not v['relocation_qualified']}
    if reader == 0x315a860:
        if not (missing == {0x30273d0: [26, 27], 0x30030e0: [38, 39]}):
            raise AssertionError()
        if not (all(hex(a) not in calls[hex(visitor)] for a in missing)):
            raise AssertionError()
        for addr, start, off in [(0x30273d0, 25, 8), (0x30030e0, 37, 16)]:
            obj, fn = pairs[reader]
            x = calls[hex(reader)][hex(addr)][0]
            [sym] = [s for pos, k, s, d in fn[2] if pos == x]
            code = resolve(objs, obj, sym)[1]
            if not (code[start:start+4] == bytes([0x48, 0x8b, 0x7f, off])):
                raise AssertionError()
            if not (t.read(addr+start, 4) == bytes([0x48, 0x83, 0xc7, off])):
                raise AssertionError()
    else:
        if not (not missing):
            raise AssertionError()

    # The five equal-length SeqMap readers are not interchangeable. Follow
    # the pending specialization through its cleanup edge to the tree.
    tree = 0x392ffe0 if reader == 0x315a860 else 0x5246b60
    inner, cleanup = ((0x331edb0, 0x3013a40) if reader == 0x315a860
                      else (0x4adde80, 0x48608f0))
    for a in (inner, cleanup):
        rec = helpers[hex(a)]
        if not ('BTreeSet<(alt_state_decode::Address, alt_state_decode::Time)>' in rec['symbol']):
            raise AssertionError()
        if not (rec['relocation_qualified']):
            raise AssertionError()
    if not (helpers[hex(inner)]['source_size'] == 2433):
        raise AssertionError()
    if not (helpers[hex(cleanup)]['source_size'] == 300):
        raise AssertionError()
    obj, fn = pairs[reader]
    path = []
    for a, nxt in [(reader, inner), (inner, cleanup), (cleanup, tree)]:
        edges = [(x, s) for x, k, s, d in fn[2] if k == 4 and d == -4 and dest(t, a, x) == nxt]
        if not (edges):
            raise AssertionError()
        for x, s in edges:
            g = resolve(objs, obj, s)
            if nxt == tree:
                if not ('BTreeMap<(alt_state_decode::Address, alt_state_decode::Time)' in c.demangle([g[0]])[0]):
                    raise AssertionError()
            else:
                if not (helper(t, nxt, g) == helpers[hex(nxt)]):
                    raise AssertionError()
            edge(t, a, a+x-1, nxt)
            path.append([hex(a+x-1), t.read(a+x-1, 5).hex(), hex(nxt)])
        fn = g
        [obj] = [o for o in objs if any(f is fn for f in o.funcs)]
    if not (len(metadata) == len(helpers) == 39):
        raise AssertionError()
    return dict(helpers=helpers, fields=calls, pending_path=path, metadata=metadata)


def chain(t, frames, root, variant, offset):
    if variant == 'pending':
        DROP, READER, VISITOR = 0x3029af0, 0x315a860, 0x2f94e10
        tree, cleanup = 0x392ffe0, 1229
        SIZES = {DROP: 1275, READER: 13730, VISITOR: 3055}
    else:
        DROP, READER, VISITOR = 0x4875f20, 0x4a92560, 0x47e7620
        tree, cleanup = 0x5246b60, 1213
        SIZES = {DROP: 1259, READER: 13730, VISITOR: 3026}
    objs = objects(root/variant)
    pairs = {DROP: drop_pair(objs), READER: select(objs, 'any_inner'), VISITOR: select(objs, 'visit_seq')}
    records = {}
    for a, (o, f) in pairs.items():
        n = SIZES[a]
        if not (len(f[1]) == n and frames[a]['end'] == t.fde[a] == a+n):
            raise AssertionError()
        target = t.read(a, n)
        result = c.byte_progress.compare(f[1], target, relocs(f))
        if not (result['relocation_qualified']):
            raise AssertionError()
        counts, bad, _ = c.operand_check(t, o, f, a)
        if not (not bad):
            raise AssertionError()
        if a == READER:
            if not (counts['jump-table'] == 5):
                raise AssertionError()
        records[hex(a)] = dict(result, source_sha256=sha(f[1]), target_sha256=sha(target),
                                frame=unwind(t, o, f, frames[a]), symbol=c.demangle([f[0]])[0])
    caller, reader = pairs[READER]
    sites = {}
    for x, addr in [(4588, VISITOR), (8693, DROP), (12350, DROP)]:
        [s] = [s for off, k, s, d in reader[2] if off == x and k == 4 and d == -4]
        if not (resolve(objs, caller, s) == pairs[addr][1]):
            raise AssertionError()
        edge(t, READER, READER+x-1, addr)
        sites[hex(READER+x-1)] = t.read(READER+x-1, 5).hex()
    o, f = pairs[DROP]
    rows, body = relocs(f), f[1]
    if not (len(rows) == 43):
        raise AssertionError()
    fields, helpers = {}, {}
    for x, k, s, d in f[2]:
        a = dest(t, DROP, x)
        if not (d == -4 and k in (2, 4, 9)):
            raise AssertionError()
        fields[x] = hex(a)
        if k == 9:
            if not (t.rel[a] == GOT[a] and GOT[a] in t.fde):
                raise AssertionError()
        elif k == 2:
            line, col = LOCS[a]
            if not (t.read(a+8, 16) == struct.pack('<QII', 69, line, col)):
                raise AssertionError()
            if not (t.read(t.rel[a], 69).endswith(b'hashbrown-0.15.2/src/raw/mod.rs')):
                raise AssertionError()
        elif a == 0x63f0a50:
            if not (s.name == '_Unwind_Resume'):
                raise AssertionError()
        else:
            g = resolve(objs, o, s)
            rec = helper(t, a, g)
            if a == tree:
                if not ('BTreeMap<(alt_state_decode::Address, alt_state_decode::Time)' in rec['symbol']):
                    raise AssertionError()
                if not (rec['source_size'] == rec['target_size'] == 849):
                    raise AssertionError()
                if not (len(rec['non_relocation_difference_offsets']) == 14):
                    raise AssertionError()
            else:
                if not (rec['relocation_qualified']):
                    raise AssertionError()
            if not (helpers.setdefault(hex(a), rec) == rec):
                raise AssertionError()
    if not (len(helpers) == 8):
        raise AssertionError()
    if not (fields[798] == fields[cleanup] == hex(tree)):
        raise AssertionError()
    if not (t.read(DROP+790, 4) == bytes.fromhex('488d5f38')):
        raise AssertionError()
    if not (t.read(DROP+815, 4) == bytes.fromhex('486bf038')):
        raise AssertionError()
    tcode = t.read(DROP, len(body))
    for i in (0, 793, 818, 797, cleanup-1):
        changed = bytearray(body)
        changed[i] ^= 1
        if not (not c.byte_progress.compare(changed, tcode, rows)['relocation_qualified']):
            raise AssertionError()
    for i in (798, cleanup):
        missing = [r for r in rows if r['offset'] != i]
        if not (not c.byte_progress.compare(body, tcode, missing)['relocation_qualified']):
            raise AssertionError()
        if not (dest(t, DROP, i+1) != tree):
            raise AssertionError()
    if not (DROP+1 not in t.fde):
        raise AssertionError()
    if variant == 'owned':
        other = 0x18a1ab0
        if not (frames[other]['end'] == other+len(body)):
            raise AssertionError()
        edge(t, 0x1a59020, 0x1a59020+8821, other)
        edge(t, 0x1a59020, 0x1a59020+12764, other)
        alt = c.byte_progress.compare(body, t.read(other, len(body)), rows)
        if not (alt['relocation_qualified'] and not c.operand_check(t, o, f, other)[1]):
            raise AssertionError()
        records[hex(other)] = dict(alt, frame=unwind(t, o, f, frames[other]),
                                   destinations=[hex(dest(t, other, x)) for x, k, s, d in f[2]],
                                   target_sha256=sha(t.read(other, len(body))), source_sha256=sha(body))
        # Re-evaluate the two other unresolved cleanup edges of the lower
        # dispatcher against concrete pending-removal types in this build.
        for addr, n, sites_in_parent in [(0x188bfc0, 300, [0x1a5c696]),
                                         (0x1891110, 328, [0x1a59469, 0x1a5a8ae])]:
            [(owner, fn)] = [(obj, g) for obj in objs for g in obj.funcs
                             if len(g[1]) == n and 'SeqMap' in g[0]]
            name = c.demangle([fn[0]])[0]
            if not ('BTreeSet<(alt_state_decode::Address, alt_state_decode::Time)>' in name):
                raise AssertionError()
            if not (('Option<' in name) == (n == 328)):
                raise AssertionError()
            for site in sites_in_parent:
                edge(t, 0x1a59020, site, addr)
            target = t.read(addr, n)
            if not (frames[addr]['end'] == t.fde[addr] == addr+n):
                raise AssertionError()
            q = c.byte_progress.compare(fn[1], target, relocs(fn))
            if not (q['relocation_qualified'] and not c.operand_check(t, owner, fn, addr)[1]):
                raise AssertionError()
            direct = [dest(t, addr, x) for x,k,s,d in fn[2] if k == 4]
            if not (direct == [0x246fa80, 0x188fa10, 0x246fa80, 0x63f0a50]):
                raise AssertionError()
            records[hex(addr)] = dict(q, frame=unwind(t, owner, fn, frames[addr]),
                                      symbol=name, target_sha256=sha(target), source_sha256=sha(fn[1]),
                                      direct=[hex(v) for v in direct], sites=[hex(v) for v in sites_in_parent])
    _, control = drop_pair(objects(root/'full'))
    if not (len(control[1]) == 1182):
        raise AssertionError()
    rec = records[hex(DROP)]
    w = dict(start=DROP, end=t.fde[DROP], offset=offset, dependency='rust-core', component='foundation',
             symbol='core::ptr::drop_in_place of L1 AgentTracker with ordered pending removals ('+variant+')',
             body_sha256=sha(body), target_body_sha256=sha(tcode), relocations=rows,
             raw_equal_bytes=rec['raw_equal_bytes'])
    return w, body, records, dict(direct=direct_helpers(t, frames, objs, pairs, READER, VISITOR),
                fields=fields,
                got={hex(k):hex(v) for k,v in GOT.items()}, helpers=helpers, sites=sites,
                control=dict(length=len(control[1]), sha256=sha(control[1])))


def build(t, frames, root):
    w1, b1, r1, a = chain(t, frames, root, 'pending', 0)
    w2, b2, r2, b = chain(t, frames, root, 'owned', len(b1))
    prior = Path('research/work-items/RE-009-abci-agent-drop/bodies.bin')
    if not (prior.read_bytes() == b2):
        raise AssertionError()
    return dict(target_sha256=c.SHA, comparisons=r1 | r2, windows=[w1], windows_total=1,
                bytes_total=len(b1), raw_equal_bytes=w1['raw_equal_bytes'],
                repeated=dict(path=str(prior), sha256=sha(b2), relocations=w2['relocations']),
                pending=a, owned=b), b1


def main():
    t = c.Target()
    imports(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    if not (Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()):
        raise AssertionError()
    doc, body = build(t, frames, Path(sys.argv[1]))
    if not ((doc, body) == build(t, frames, Path(sys.argv[2]))):
        raise AssertionError()
    print('node115', c.SHA)
    for a, rec in doc['comparisons'].items():
        print(a, rec['bytes'], 'raw', rec['raw_equal_bytes'], 'outside fields', rec['non_relocation_bytes'],
              'LSDA', len(rec['frame']['lsda_hex'])//2)
    for name, tree in [('pending','0x392ffe0'), ('owned','0x5246b60')]:
        report = doc[name]['direct']
        for addr, targets in report['fields'].items():
            good = sum(report['helpers'][a]['relocation_qualified'] for a in targets)
            print(addr, 'direct helpers', good, '/', len(targets))
        print('frames', len(report['metadata']), 'with LSDA',
              sum(bool(v['frame']['lsda_hex']) for v in report['metadata'].values()))
        print('pending path', report['pending_path'])
        print('open', tree, doc[name]['helpers'][tree]['non_relocation_difference_offsets'])
    for name, blob in [('bodies.bin', body), ('census.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode())]:
        path = HERE/name
        if '--write' in sys.argv:
            path.write_bytes(blob)
        if not (path.read_bytes() == blob):
            raise AssertionError()
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    main()
