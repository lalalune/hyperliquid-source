"""RE-012 #3927. Place both time-lock alerter I/O paths in one build."""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path('research/work-items/RE-012-node115-node-time-lock-directory')
sys.path.insert(0, str(ROOT/'listing'))
import listing
from bypass import (Base, GOT, IO_INNER, READ, RESUME, TEXT, TEXT_DROP, TEXT_INNER,
                    TEXT_TABLE, c, controls, digest, fmt, operands, reject, require,
                    routes, symbol)

TRIM, MEMCPY = 0x150caf0, 0x64df508
SLOTS = {**GOT, 0x64e09c0: (0x5ca4940, 'read_to_string5inner'),
         0x64df498: (0x141e264, 'raw_vec12handle_error'),
         0x64dfc30: (0x479266, 'WHITESPACE_MAP')}
BODY = {READ: 252, TRIM: 663, TEXT: 115, 0x15ebba0: 19, 0x150d950: 58,
        0x14cbdd0: 110, 0x14cc590: 167, TEXT_DROP: 114, TEXT_INNER: 209, 0x14c4960: 90}


def compare(folder, m, eh, frames, before):
    result = listing.compare(folder, m, eh, frames, before)
    rows = result['rows']
    o = c.Objects(Base(folder))
    names = {READ: o.find('read_file_to_string17')}
    for va, length in BODY.items():
        name = names[va]
        e, idx, body = o.text(name)
        links = o.links(e, idx)
        native = m.read(va, length)
        refs = operands(native, va)
        require(len(body) == length and refs.keys() == links.keys(), hex(va))
        controls(body, va, refs, native)
        if va == READ:
            require(refs[64] == TRIM and refs[199] == TEXT, 'success and error')
            reject(lambda: c.place(body, va, {**refs, 199: listing.IO}.items(), native))
        elif va == TRIM:
            require('trim_matches17' in name and refs == {20: 0x64dfc30, 364: 0x64dfc30}, 'trim')
        else:
            old = before['code'][str(va)]
            require(old['body'] == body.hex() and old['target'] == native.hex()
                    and refs == {r[0]: r[4] for r in old['edges']}, 'prior callee')
        edges = []
        for pos, (kind, add, s) in sorted(links.items()):
            dst, role = refs[pos], symbol(e, s)
            edges.append((pos, kind, add, role, dst))
            require(add == -4, 'PC addend')
            if kind == 9 and dst == MEMCPY:
                require(role == 'memcpy' and va == READ and pos == 122, 'external copy')
            elif kind == 9:
                dest, label = SLOTS[dst]
                require(m.relative[dst] == dest and label in role, 'GOT binding')
            elif dst == TEXT_TABLE:
                require(kind == 2 and va == 0x14cc590, 'owned table')
                raw, ptrs = fmt.literal(e, s), o.links(e, s['st_shndx'])
                require(len(raw) == 48 and set(ptrs) == set(range(0, 48, 8)), 'table extent')
                slots = {k: m.relative[dst+k] for k in ptrs}
                c.check_table(m, dst, raw, slots)
                methods = {}
                for k, label in zip(sorted(ptrs), c.ROLES, strict=True):
                    typ, delta, method = ptrs[k]
                    methods[k] = symbol(e, method)
                    require((typ, delta) == (1, 0) and label in methods[k], 'table role')
                require(slots[0] == TEXT_DROP, 'message drop')
                names[TEXT_DROP] = methods[0]
                result['message'] = dict(slots=slots, methods=methods, raw=raw.hex())
                reject(lambda: c.check_table(m, dst, raw, {**slots, 0: listing.IO_DROP}))
            elif dst == 0x431545:
                raw = fmt.literal(e, s)
                require(kind == 2 and va == TEXT and b'read_file_to_string ' in raw
                        and m.read(dst, len(raw)) == raw, 'read diagnostic')
                result['diagnostic'] = raw.hex()
            else:
                require(kind == (2 if dst == 0x15ebba0 else 4)
                        and names.setdefault(dst, role) == role, 'direct reference')
        rows[va] = dict(symbol=name, body=body.hex(), target=native.hex(), edges=edges,
                        unwind=c.metadata(o, e, idx, body, m, eh, frames, va))
    require('read_file_to_string28' in names[TEXT] and names[RESUME] == '_Unwind_Resume'
            and 'LazyLock' in names[listing.LAZY] and '3msg' in names[0x14cbe40], 'helpers')
    require(rows[IO_INNER]['body'] == rows[TEXT_INNER]['body']
            and rows[IO_INNER]['symbol'] != names[TEXT_INNER]
            and rows[IO_INNER]['target'] != rows[TEXT_INNER]['target'], 'twins')
    require([p for p, _, _, _, dst in rows[TEXT]['edges'] if dst == TEXT_INNER] == [75, 97],
            'ordinary and unwind cleanup')
    return result


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument('first', type=Path)
    cli.add_argument('second', type=Path)
    cli.add_argument('baseline', type=Path)
    cli.add_argument('--write', action='store_true')
    args = cli.parse_args()
    require(args.first.resolve() != args.second.resolve(), 'distinct builds')
    m = c.exits.arg.count.rep.readers.Image()
    sha = digest(m.data)
    before = json.loads((ROOT/'bypass/records.json').read_bytes())
    require(sha == c.exits.v.LINK.BASE.TARGET_SHA == before['target_sha256'], 'node #115')
    old = before['mismatch'][str(READ)]
    require(len(bytes.fromhex(old['source'])) == 259 and old['source_offset'] == 206
            and old['native'] == m.read(READ, 252).hex(), 'negative')
    baseline = c.Objects(Base(args.baseline))
    e, idx, body = baseline.text(baseline.find('read_file_to_string17'))
    links = baseline.links(e, idx)
    require(body.hex() == old['source'] and
            [[p, k, add, symbol(e, s)] for p, (k, add, s) in sorted(links.items())] == old['refs'],
            'same source without import option')
    reject(lambda: c.place(body, READ, operands(m.read(READ, 252), READ).items(), m.read(READ, 252)))
    elf = c.ELFFile(c.BytesIO(m.data))
    eh = elf.get_section_by_name('.eh_frame')
    dyn = elf.get_section_by_name('.rela.dyn')
    reloc, = [r for r in dyn.iter_relocations() if r['r_offset'] == MEMCPY]
    require((reloc['r_info_type'], reloc['r_addend']) == (6, 0) and
            elf.get_section(dyn['sh_link']).get_symbol(reloc['r_info_sym']).name == 'memcpy',
            'GLOB_DAT')
    _, records = c.exits.arg.count.output.pool.counter.eh_frame_records(m.data)
    frames = {r['start']: r for r in records}
    require(routes(m, frames) == before['caller_sha256'], 'alerter')
    extents = {**BODY, **listing.LENGTHS, **{k: v[1] for k, v in listing.COLLECTORS.items()}}
    for va, length in extents.items():
        require(frames[va]['end'] == va+length and
                [r for r in records if r['start'] < va+length and va < r['end']] == [frames[va]],
                'unique FDE')
    a, b = [compare(d, m, eh, frames, before) for d in (args.first, args.second)]
    require(a == b, 'build drift')
    raw = (json.dumps(dict(target_sha256=sha, **a), sort_keys=True, separators=(',', ':'))+'\n').encode()
    path = Path(__file__).with_name('records.json')
    if args.write:
        path.write_bytes(raw)
    require(path.read_bytes() == raw, 'record drift')
    print('RE-012 #3927 node #115', sha)
    print('Two builds, records', digest(raw))
    print('Default import reader', len(body), digest(body), 'rejected')
    for va, row in a['rows'].items():
        body, target = bytes.fromhex(row['body']), bytes.fromhex(row['target'])
        print(hex(va), 'raw', sum(x == y for x, y in zip(body, target, strict=True)),
              'fields', len(row['edges']), 'placed', len(body))
    for va, row in a['unequal'].items():
        print(hex(va), 'unequal extents', len(row['source'])//2, len(row['target'])//2)


if __name__ == '__main__':
    main()
