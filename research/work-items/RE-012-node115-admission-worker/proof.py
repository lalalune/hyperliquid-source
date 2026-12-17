"""RE-012. Follow both exits of the #115 transport worker diagnostic."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
TIMING = HERE.parent / 'RE-012-node115-timed-acquire'
sys.path.insert(0, str(TIMING))
import proof as timing
from replay import SHA256, Units, compare, displacement, image, require, row, sha, stable, summarize
from abci_greeting_115 import eh_frame_records, parse_lsda, sections

POOL, SCOPE, POP, ENTER, SNAP = 0x4770f40, 0x4774c50, 0x4787f20, 0x476a390, 0x476a290
ACCESS, CELL, TIMED = 0x4774fa0, 0x64965f8, timing.TIMED
NOW, RESUME = timing.NOW, timing.UNWIND
RAYON, HELD = -0x488, -0x1180
DESTS = [CELL, ENTER, RAYON, CELL, SNAP, NOW, 0x64e0a90, 0x7e15c1,
         0x4769f70, 0x476a0f0, 0x476a170, 0x64e0a98, 0x432670, 0x64df4b8, 0x64df4a0,
         TIMED, POP, TIMED, 0x64df4a0, POP, RESUME, 0x64df4c0]
DIRECT = {ENTER: 'LocalKey', SNAP: 'LocalKey', NOW: 'Timespec3now',
          TIMED: '13timed_acquire', POP: 'lock_id..Pop'}
ADAPTERS = {0x4769f70: 'Display', 0x476a0f0: 'Debug', 0x476a170: 'Debug'}
GOT = {0x64e0a90: ('10occurrence', 0x1563d10), 0x64e0a98: ('7Display3fmt', 0x1689420),
       0x64df4b8: ('7__eprint', 0x5c9b900), 0x64df4a0: ('_rjem_sdallocx', 0x635de30),
       0x64df4c0: ('16panic_in_cleanup', 0x1680cab)}
LITERALS = {0x7e15c1: b'unexpected rayon thread index',
            0x432670: b'\x08[error] \xc0\x0b @@ [self: \xc0\x0c] @ [stack: \xc0\x10] n_occurrences=\xc0\x01\n\0'}


def unwind(im):
    expect = {
        POOL: {0x4770fe7: 0x47710be, 0x47710c6: 0x47710d3},
        SCOPE: {0x4774caf: None, 0x4774ce1: 0x4774e90,
                0x4774d03: 0x4774e71, 0x4774d13: 0x4774e71, 0x4774dbc: 0x4774e71,
                0x4774e09: 0x4774e90, 0x4774e1b: None, 0x4774e4f: None, 0x4774e98: 0x4774ea5},
        ENTER: {0x476a4e9: 0x476a902, 0x476a57a: 0x476a91a, 0x476a65c: 0x476a8d9,
                0x476a785: 0x476a8e2, 0x476a92e: 0x476a967},
    }
    secs, result = sections(im.blob), []
    for fde in eh_frame_records(im.blob, secs)[1]:
        pc = fde['start']
        if pc not in expect:
            continue
        require(im.exact_fde(pc)[1] == fde['end'], 'unwind function')
        entries = parse_lsda(im.blob, secs, fde)
        for site, landing in expect[pc].items():
            r, = (x for x in entries if x['start'] <= site < x['end'])
            action = int(landing in (0x47710d3, 0x4774ea5, 0x476a967))
            require(im.read(site, 1) in (b'\xe8', b'\xff') and
                    (r['landing'], r['action']) == (landing, action), f'LSDA {site:#x}')
            result.append(dict(r, raw=r['raw'].hex(), site=site, function=pc))
    require(len(result) == 16, 'missing site')
    return result


def checked_fn(im, u, fn, pc, offset):
    end = im.exact_fde(pc)[1]
    target = im.read(pc, end-pc)
    fields = []
    for off, kind, addend, sym in fn[0].rela(fn[2]):
        field = dict(offset=off, kind=kind, addend=addend)
        if kind == 22:
            field['relaxation'] = 'gottpoff-ie-le'
            want = RAYON if pc == SCOPE else HELD
            name = 'rayon_core8registry19WORKER_THREAD_STATE' if pc == SCOPE else 'lock_id4HELD'
            require(name in sym[0] and struct.unpack_from('<i', target, off)[0] == want,
                    'TLS reference')
        fields.append(field)
    require(sum(f['kind'] == 22 for f in fields) == int(pc in (SCOPE, POP, ACCESS)), 'TLS count')
    info = dict(start=pc, end=end, target=target.hex(), target_body_sha256=sha(target),
                binary=u.binary, symbol=stable(fn[1]), source_offset=offset, source_size=len(fn[3]),
                source_body_sha256=sha(fn[3]), relocations=fields, comparison=compare(fn[3], target, fields))
    require(info['comparison']['relocation_qualified'], f'body {pc:#x}')
    return info


def bind(im, u, fn, target, rel, dest, found):
    off, kind, addend, sym = rel
    label = stable(sym[0])
    info = dict(offset=off, symbol=label, operand=dest)
    require(addend == -4, 'addend')
    if dest == RAYON:
        require((off, kind) == (117, 22) and target[114:126] ==
                bytes.fromhex('48c7c078fbffff6448833800'), 'worker slot')
        (_, sec, pos, size, tag), = u.all[sym[0]]
        require('rayon_core8registry19WORKER_THREAD_STATE' in label and
                (sec, pos, size, tag) == ('.tbss.'+sym[0], 0, 8, 6), 'source worker cell')
        return dict(info, width=size, instruction=target[114:126].hex())
    require(displacement(SCOPE, target, off) == dest, f'redirect at {off}')
    if dest == CELL:
        obj, sec, pos = u.data(fn[0], sym)
        require(kind == 2 and not pos and obj.data[sec] == bytes(8), 'accessor cell')
        ref, = obj.rela(sec)
        require(ref[:3] == (0, 1, 0) and im.relative()[CELL] == ACCESS, 'stack accessor slot')
        pc, child = ACCESS, u.func(obj, ref[3])
    elif dest in DIRECT or dest in ADAPTERS:
        require(kind == (2 if dest in ADAPTERS else 4), 'local function operand')
        pc, child = dest, u.child(fn, off, (DIRECT | ADAPTERS)[dest])
        if pc in ADAPTERS:
            require('LimitedDisplay' in child[1], 'bounded diagnostic')
    elif dest in GOT:
        fragment, pc = GOT[dest]
        require(kind == 9 and fragment in label and im.relative()[dest] == pc, f'indirect function {dest:#x}')
        if pc == 0x635de30:
            return dict(info, target=im.exact_fde(pc))
        child = u.child(fn, off, fragment)
    elif dest == RESUME:
        stub = im.read(dest, 6)
        slot = displacement(dest, stub, 2)
        require(kind == 4 and stub[:2] == b'\xff\x25' and
                im.imports[slot] == label == '_Unwind_Resume', 'unwind import')
        return dict(info, slot=slot)
    else:
        literal = LITERALS[dest]
        obj, sec, pos = u.data(fn[0], sym)
        require(kind == 2 and obj.data[sec][pos:pos+len(literal)] ==
                im.read(dest, len(literal)) == literal, 'diagnostic text')
        return dict(info, literal=literal.hex())
    require(found.setdefault(pc, child) == child, 'inconsistent repeated call')
    return dict(info, target=im.exact_fde(pc), child_sha256=sha(child[3]))


def origin(im, u):
    n, = (n for n in u.all if '4Pool17try_acquire_owned' in n and not n.startswith('.'))
    pool = u.func(None, (n, '', 0, 0, 2))
    code = im.read(POOL, len(pool[3]))
    require(code[165:168] == b'\x31\xc9\xe8' and displacement(POOL, code, 168) == SCOPE,
            'clear skip flag followed by direct call')
    scope = u.child(pool, 168, '6LockId5track')
    addr = displacement(POOL, code, 151)
    require(addr == 0x6496548, 'caller location')
    path, line, col = im.location(addr, im.relative())
    ref, = (x for x in pool[0].rela(pool[2]) if x[0] == 151)
    obj, sec, pos = u.data(pool[0], ref[3])
    zero, size, ln, column = struct.unpack('<QQII', obj.data[sec][pos:])
    name, = obj.rela(sec)
    owner, part, start = u.data(obj, name[3])
    start += name[2]
    require(ref[1:3] == (2, -4) and name[:2] == (0, 1) and zero == 0 and
            owner.data[part][start:start+size].decode() == path == 'net_utils/src/ip_semaphore.rs' and
            (ln, column) == (line, col) == (37, 51), 'file, line, column')
    return pool, scope, dict(address=addr, path=path, line=line, column=col, call=code[165:172].hex())


def controls(im, u, fn, scope):
    code = bytes.fromhex(scope['target'])
    fields = scope['relocations']
    masks = {i for f in fields for i in range(f['offset'], f['offset']+4)} | {114, 115, 116}
    for i in set(range(len(code))) - masks:
        bad = bytearray(code)
        bad[i] ^= 1
        require(not compare(fn[3], bad, fields)['relocation_qualified'], f'mutation {i}')
    for rel, dest in zip(fn[0].rela(fn[2]), DESTS, strict=True):
        bad = bytearray(code)
        bad[rel[0]] ^= 1
        require(compare(fn[3], bad, fields)['relocation_qualified'], 'control outside mask')
        try:
            bind(im, u, fn, bytes(bad), rel, dest, {})
        except ValueError:
            continue
        raise ValueError('redirect accepted')
    for i in range(114, 117):
        bad = bytearray(code)
        bad[i] ^= 1
        try:
            compare(fn[3], bytes(bad), fields)
        except ValueError:
            continue
        raise ValueError('TLS change accepted')
    return dict(unmasked=len(code)-len(masks), redirects=len(DESTS), tls=3)


def prior(im, main, separate):
    # Force a fresh comparison against active sources, including both branches
    # of the entry helper. Preserve all differences in code reached below it.
    prev = json.loads((TIMING/'records.json').read_text())
    u = Units(separate, 'ip-admission')
    timed = timing.root(u)
    context, funcs, _, missing = timing.trace(im, u, timed)
    require(json.loads(json.dumps(context)) == prev['context'], 'prior registry')
    slot_units = Units(main, 'slot')
    n, = (n for n in slot_units.all if '15local_semaphore' in n and not n.startswith('.'))
    slot = slot_units.func(None, (n, '', 0, 0, 2))
    changes = []
    for r in prev['records']:
        pc = r['start']
        if pc == timing.SLOT:
            info = timing.checked(im, slot_units, pc, slot, r['source_offset'])
            require(info['source_body_sha256'] == r['source_body_sha256'] and
                    info['target_body_sha256'] == r['target_body_sha256'] and
                    info['relocations'] == r['relocations'] and info['comparison'] == r['comparison'],
                    'standalone insertion')
            for old, new in zip(r['bindings'], info['bindings'], strict=True):
                require(new['offset'] == old['offset'] and new['operand'] == old['operand'], 'slot operand')
                if old.get('child_sha256') != new.get('child_sha256'):
                    changes.append(new)
        else:
            info = timing.checked(im, u, pc, funcs[pc], r['source_offset'])
            info['driver_units'] = 15
            require(json.loads(json.dumps(info)) == r, f'timed record {pc:#x}')
    require([r['offset'] for r in changes] == [303], 'unexpected insertion differences')
    alternate_scope = origin(im, u)[1]
    variants = [(SCOPE, u, alternate_scope), (timing.SLOT, u, missing[timing.SLOT]),
                (timing.RING, slot_units, slot_units.child(slot, 303, '10insert_mut'))]
    return dict(summary=prev['summary'], registry=context['registry'], slot_callee_changes=changes), variants


def run(directory, separate):
    im = image()
    u = Units(directory, 'ip-admission')
    pool, fn, caller = origin(im, u)
    root = checked_fn(im, u, fn, SCOPE, 0)
    target = bytes.fromhex(root['target'])
    found = {POOL: pool}
    root['bindings'] = [bind(im, u, fn, target, rel, dest, found)
                        for rel, dest in zip(fn[0].rela(fn[2]), DESTS, strict=True)]
    require(len(found) == 14, 'helper count')
    # At this site the target calls grow_one indirectly. The current
    # monomorphization has a direct call and is a byte shorter.
    grow = im.read(0x476a65c, 6)
    require(grow[:2] == b'\xff\x15' and displacement(0x476a65c, grow, 2) == 0x64e0098
            and im.relative()[0x64e0098] == 0x14caaf0, 'stack growth')
    u.child(found[ENTER], 717, '8grow_one')
    found[0x477d230] = u.child(found[ENTER], 346, '9from_iter')
    out = dict(target_sha256=SHA256, caller=caller, unwind=unwind(im),
               controls=controls(im, u, fn, root), records=[root], supporting=[], unmatched=[])
    lines, pos = [fn[3].hex()], len(fn[3])
    for pc, child in found.items():
        if pc in (ENTER, TIMED, 0x1563d10):
            info = row(im, u, pc, child, pos)
            require(info['comparison'] is None, f'helper extent {pc:#x}')
            out['unmatched'].append(info)
        else:
            info = checked_fn(im, u, child, pc, pos)
            out['supporting'].append(info)
        lines.append(child[3].hex())
        pos += len(child[3])
    out['summary'] = summarize([root['comparison']])
    out['prior'], variants = prior(im, directory, separate)
    out['variants'] = []
    for pc, units, child in variants:
        info = row(im, units, pc, child, pos)
        require(info['comparison'] is None, 'recheck alternative')
        out['variants'].append(info)
        lines.append(child[3].hex())
        pos += len(child[3])
    return out, '\n'.join(lines)+'\n'


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('directory', type=Path)
    p.add_argument('timing', type=Path)
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    result, raw = run(args.directory, args.timing)
    for name, data in [('records.json', json.dumps(result, indent=2)+'\n'), ('rebuilt.hex', raw)]:
        if args.write:
            (HERE/name).write_text(data)
        else:
            require((HERE/name).read_text() == data, name+' differs')
    print(SHA256, result['summary'], result['controls'])
    print(result['caller'], len(result['unwind']), 'unwind sites')
    for label in ('records', 'supporting', 'unmatched', 'variants'):
        for r in result[label]:
            print(label, hex(r['start']), r['end']-r['start'], r['source_size'],
                  (r['comparison'] or {}).get('raw_equal_bytes', 'extent mismatch'))
    print('Prior', result['prior'])
