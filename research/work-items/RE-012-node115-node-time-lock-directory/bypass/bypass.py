"""RE-012 #3927. Identify both bypass payloads at the alerter reports."""
import argparse
import json
import sys
from pathlib import Path

DIR = Path('research/work-items/RE-012-node115-node-time-lock-directory')
sys.path.insert(0, str(DIR/'caller'))
from caller import CALLER, caller
from trace import Base, GOT, c, controls, digest, fmt, operands, reject, require, symbol

LIST, READ = 0x15021d0, 0x1502320
IO, TEXT = 0x14cc980, 0x1502420
IO_TABLE, TEXT_TABLE = 0x63fa3a8, 0x63fa198
IO_DROP, TEXT_DROP = 0x14cb850, 0x14cb790
IO_INNER, TEXT_INNER = 0x14c4d00, 0x150c590
PARTIAL, OWNED = 0x14c5540, 0x14cc070
LAZY, RESUME = 0x1553950, 0x63f0a50
PATH = {
    0x5a69f8e: 'ff153c6aa7004c8b642420837c2418010f858c00000049bd0000000000000080',
    0x15021eb: '0fb6442408488b3c243c020f848f000000',
    0x150228b: 'e8f0a6fcff48894308b801000000ebe4',
    0x5a69fcb: '48b800000000000000804939c548899c24a80000000f84ea000000',
    0x5a6a1f1: 'ff15e167a7004c8b7c24704c8b6c247848b800000000000000804939c70f8409010000',
    0x1502345: '4c8b742410488b5c24184c89f048f7d8707f',
    0x15023d6: '49be00000000000000804889e74889dee835000000498947084d8937ebd0',
}


def routes(m, frames):
    previous = json.loads((DIR/'caller/records.json').read_bytes())
    observed = caller(m, frames[CALLER])
    require(json.loads(json.dumps(observed)) == previous['caller'], 'caller replay')
    for va, value in PATH.items():
        require(m.read(va, len(value)//2).hex() == value, 'bypass transfer')
    for pos, slot, va in [(0x5a69f8e, 0x64e09d0, LIST), (0x5a6a1f1, 0x64e09d8, READ)]:
        require(operands(m.read(pos, 6), pos) == {2: slot} and m.relative[slot] == va, 'wrapper')
    return digest(bytes.fromhex(observed['body']))


def build(folder, m, eh, frames):
    o = c.Objects(Base(folder))
    names, code, tables, mismatch = {}, {}, {}, {}
    for va, role, size, at, target_at, child in [
        (LIST, 'non_directories17', 197, 182, 188, IO),
        (READ, 'read_file_to_string17', 259, 206, 199, TEXT),
    ]:
        name = o.find(role)
        e, idx, body = o.text(name)
        links = o.links(e, idx)
        native = m.read(va, frames[va]['end']-va)
        require(len(body) == size != len(native) and operands(native, va)[target_at] == child,
                'retain wrapper extent mismatch')
        k, add, s = links[at]
        require((k, add, body[at-1]) == (4, -4, 232), 'conversion call')
        names[child] = symbol(e, s)
        require(native[target_at-1] == 232, 'direct conversion')
        mismatch[va] = dict(symbol=name, source=body.hex(), native=native.hex(), frame=frames[va],
                            source_offset=at, target_offset=target_at,
                            refs=[(p,k,a,symbol(e,t)) for p,(k,a,t) in sorted(links.items())])
    require('convert..From' in names[IO] and 'read_file_to_string28' in names[TEXT], 'origins')

    def compare(va):
        e, idx, body = o.text(names[va])
        native = m.read(va, frames[va]['end']-va)
        fields = operands(native, va)
        links = o.links(e, idx)
        require(len(body) == len(native) and links.keys() == fields.keys(), 'full extent')
        controls(body, va, fields, native)
        edges = []
        for p, (k, add, s) in sorted(links.items()):
            name, dst = symbol(e, s), fields[p]
            edges.append((p, k, add, name, dst))
            require(add == -4, 'addend')
            if k == 9:
                dest, role = GOT[dst]
                require(role in name and m.relative[dst] == dest, 'slot')
            elif k == 4 and dst == RESUME:
                require(name == '_Unwind_Resume', 'PLT')
            elif k == 2 and dst == 0x431545:
                raw = fmt.literal(e, s)
                require(b'read_file_to_string ' in raw and m.read(dst, len(raw)) == raw, 'diagnostic')
                require(m.read(0x431532, len(raw)) != raw, 'directory twin')
            elif k == 2 and dst in (IO_TABLE, TEXT_TABLE):
                require((va, dst) in ((OWNED, IO_TABLE), (0x14cc590, TEXT_TABLE)), 'table origin')
                raw = fmt.literal(e, s)
                ptrs = o.links(e, s['st_shndx'])
                require(len(raw) == 48 and set(ptrs) == set(range(0, 48, 8)), 'dispatch extent')
                slots = {off: m.relative[dst+off] for off in ptrs}
                methods = {}
                for off, role in zip(sorted(ptrs), c.ROLES, strict=True):
                    typ, delta, method = ptrs[off]
                    label = methods[off] = symbol(e, method)
                    require((typ, delta) == (1, 0) and role in label, 'dispatch role')
                c.check_table(m, dst, raw, slots)
                drop = IO_DROP if dst == IO_TABLE else TEXT_DROP
                require(slots[0] == drop, 'drop identity')
                names[drop] = methods[0]
                other = TEXT_DROP if drop == IO_DROP else IO_DROP
                reject(lambda: c.check_table(m, dst, raw, {**slots, 0: other}))
                tables[dst] = dict(raw=raw.hex(), slots=slots, methods=methods)
            else:
                require(k == 4 or (k == 2 and dst == 0x15ebba0), 'code edge')
                require(names.setdefault(dst, name) == name, f'inconsistent helper {dst:#x}')
        code[va] = dict(symbol=names[va], body=body.hex(), target=native.hex(), edges=edges,
                        unwind=c.metadata(o, e, idx, body, m, eh, frames, va))

    for va in (IO, OWNED, PARTIAL, IO_DROP, IO_INNER, TEXT, 0x15ebba0, 0x150d950,
               0x14cbdd0, 0x14cc590, TEXT_DROP, TEXT_INNER, 0x14c4960):
        compare(va)
    require(names[IO_INNER] != names[TEXT_INNER] and
            code[IO_INNER]['body'] == code[TEXT_INNER]['body'], 'promoted twins')
    require(names[IO_INNER].split('.llvm.')[0] == names[TEXT_INNER].split('.llvm.')[0]
            and code[IO_INNER]['target'] != code[TEXT_INNER]['target'], 'distinct native twins')
    require([r[4] for r in code[IO_DROP]['edges'] if r[4] == IO_INNER] == [IO_INNER]*2
            and [r[4] for r in code[TEXT]['edges'] if r[4] == TEXT_INNER] == [TEXT_INNER]*2,
            'normal and exceptional drops')
    for va, pos, wrong in [(TEXT, 75, IO_INNER), (IO_DROP, 27, TEXT_INNER)]:
        native = bytes.fromhex(code[va]['target'])
        swapped = {**operands(native, va), pos: wrong}
        reject(lambda: c.place(bytes.fromhex(code[va]['body']), va, swapped.items(), native))
    require('LazyLock' in names[LAZY] and '3msg' in names[0x14cbe40], 'external helpers')
    return dict(code=code, mismatch=mismatch, tables=tables)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(args.first.resolve() != args.second.resolve(), 'distinct builds')
    m = c.exits.arg.count.rep.readers.Image()
    sha = digest(m.data)
    require(sha == c.exits.v.LINK.BASE.TARGET_SHA, 'node #115')
    eh = c.ELFFile(c.BytesIO(m.data)).get_section_by_name('.eh_frame')
    _, records = c.exits.arg.count.output.pool.counter.eh_frame_records(m.data)
    frames = {r['start']: r for r in records}
    parent = routes(m, frames)
    a, b = [build(d, m, eh, frames) for d in (args.first, args.second)]
    require(a == b, 'build drift')
    for va in [CALLER, *a['code'], *a['mismatch']]:
        end = frames[va]['end']
        require([r for r in records if r['start'] < end and va < r['end']] == [frames[va]], 'overlap')
    raw = (json.dumps(dict(target_sha256=sha, caller_sha256=parent, path=PATH, **a),
                      sort_keys=True, separators=(',', ':'))+'\n').encode()
    path = Path(__file__).with_name('records.json')
    if args.write:
        path.write_bytes(raw)
    require(path.read_bytes() == raw, 'record drift')
    print('RE-012 #3927 node #115', sha)
    print('Two builds, records', digest(raw))
    for va, r in a['code'].items():
        body, target = bytes.fromhex(r['body']), bytes.fromhex(r['target'])
        print(hex(va), 'raw', sum(x == y for x, y in zip(body, target, strict=True)),
              'fields', len(r['edges']), 'placed', len(body))
    for va, r in a['mismatch'].items():
        print(hex(va), 'unequal extents', len(r['source'])//2, len(r['native'])//2)


if __name__ == '__main__':
    main()
