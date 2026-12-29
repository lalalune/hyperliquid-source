#!/usr/bin/env python3
"""Compare the exchange model's compiled functions with node #115 (static only).

Usage: python3 -B compare.py BUILD BUILD [--write] [--register]
Each BUILD is a target directory made by build.sh. The saved post-LTO objects are read, nothing is linked or run.
"""
import argparse
import glob
import importlib.util
import json
import re
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tcp = load('tcp_replay', 'RE-012-node115-tcp-write-polls/replay.py')
DROP = r'^_ZN4core3ptr\d+drop_in_place\$LT\$'
END = r'\$u7b\$\$u7b\$closure\$u7d\$\$u7d\$\$GT\$17h[0-9a-f]{16}E(\.llvm\.\d+)?$'
FUNCS = [
    dict(key='exchange', start=0x5a41000, size=455, label='Gossip RPC exchange future drop', dependency=None,
         symbol=DROP + r'user\.\.gossip_rpc_client\.\.exchange\.\.' + END),
    dict(key='connect-retry', start=0x5a4aa40, size=283, label='Gossip RPC connect retry future drop', dependency=None,
         symbol=DROP + r'up\.\.async_sleep_retry\.\.AsyncSleepRetry.*' + END),
    dict(key='read-bytes', start=0x5958200, size=365, label='TCP frame read future drop', dependency=None,
         symbol=DROP + r'up\.\.tcp\.\.FrameRead\.\.read_bytes\.\.' + END),
    dict(key='connect', start=0x2caaf60, size=273, label='TCP Stream::connect future drop', dependency=None,
         symbol=DROP + r'up\.\.tcp\.\.Stream\.\.connect\.\.' + END),
    dict(key='core', start=0x4536b90, size=210, label='tokio Box<worker::Core> drop', dependency='vendored-crates',
         symbol=DROP + r'alloc\.\.boxed\.\.Box\$LT\$tokio\.\.runtime\.\.scheduler\.\.multi_thread\.\.worker\.\.Core\$GT\$'),
]


def entries(blob, start=0):
    """Yield (offset, id field, record bytes) of an .eh_frame section."""
    pos = start
    while pos + 4 <= len(blob):
        length, = struct.unpack_from('<I', blob, pos)
        if not length:
            pos += 4
            continue
        yield pos, struct.unpack_from('<I', blob, pos + 4)[0], blob[pos:pos + 4 + length]
        pos += 4 + length


def program(record):
    """CFA instructions of an FDE whose CIE has pcrel|sdata4 addresses, without padding."""
    size = record[16]
    assert size < 0x80
    return record[17 + size:].rstrip(b'\0')


def unwind(blob, wanted):
    """Map wanted(offset of FDE) to its CFA program and its CIE's."""
    rows = {pos: (cid, rec) for pos, cid, rec in entries(blob)}
    pos, (cid, rec), = next((p, r) for p, r in rows.items() if r[0] and wanted(p))
    cie = bytearray(rows[pos + 4 - cid][1][9:].rstrip(b'\0'))
    assert cie[:10] == b'zPLR\0\x01\x78\x10\x07\x9b'
    cie[10:14] = bytes(4)  # personality pointer, a relocation in the object
    return program(rec).hex(), cie.hex()


def objects(directory):
    for path in sorted(glob.glob(str(Path(directory) / 'x86_64-unknown-linux-gnu/release/deps/h-*.objs/*.o'))):
        elf = tcp.Elf(Path(path).read_bytes())
        table = [i for i, s in enumerate(elf.sections) if s[1] == 2]
        if table:
            yield elf, elf.symbols(table[0])


def references(elf, syms, shndx):
    out = []
    for i, s in enumerate(elf.sections):
        if s[1] == 4 and s[7] == shndx:
            for offset, info, addend in elf.rela(i):
                sym = syms[info >> 32]
                out.append((offset, info & 0xffffffff, sym[0] or elf.names[sym[2]], addend, sym[1] & 15))
    return sorted(out)


def callees(image, defined, fields, home):
    """Compare each referenced target function with the model's own function of that symbol."""
    out = {}
    text = image['text']
    for b in fields:
        va = b['target'] if b.get('callee') == 'fde' else b.get('slot', '')
        if not va.startswith('0x') or int(va, 16) not in image['starts']:
            continue
        va = int(va, 16)
        size = image['starts'][va]['range']
        name = b['symbol'].removeprefix('.text.')  # a section label stands for its one function
        found = defined.get((home, name)) or defined.get((None, name))
        if not found:
            out[hex(va)] = [size, None, None]
            continue
        elf, syms, shndx, value, length = found
        assert value == 0
        off = text[4] + va - text[3]
        out[hex(va)] = [size, length, None if size != length else len(differs(
            elf.blob(shndx)[:size], image['elf'].data[off:off + size], references(elf, syms, shndx)))]
    return dict(sorted(out.items()))


def compiled(directory):
    """Every function that fits a key by name and extent, and the bodies of all defined functions."""
    out = {f['key']: [] for f in FUNCS}
    sizes = {f['key']: set() for f in FUNCS}
    defined = {}
    for elf, syms in objects(directory):
        for index, (name, info, shndx, value, size) in enumerate(syms):
            if info & 15 != 2 or not size:
                continue
            # A local copy serves its own object only. A global definition serves all.
            defined[(id(elf) if info >> 4 == 0 else None), name] = elf, syms, shndx, value, size
            for f in FUNCS:
                if not re.match(f['symbol'], name):
                    continue
                relocs = references(elf, syms, shndx)
                sizes[f['key']].add(size)
                if size != f['size']:
                    continue
                assert value == 0 and elf.names[shndx] == '.text.' + name
                rows = tcp.lsda.decode_lsda(elf.blob(elf.index('.gcc_except_table.' + name)), 0, 0)['call_sites']
                eh = elf.index('.eh_frame')
                rela, = (i for i, s in enumerate(elf.sections) if s[1] == 4 and s[7] == eh)
                at = {o: syms[x >> 32] for o, x, _ in elf.rela(rela)}
                out[f['key']].append(dict(
                    home=id(elf), name=name, body=elf.blob(shndx)[:size], relocs=relocs,
                    rows=[[r['start_offset'], r['byte_length'], r['landing_pad'], r['action']] for r in rows],
                    cfi=unwind(elf.blob(eh), lambda p: p + 8 in at and at[p + 8][2] == shndx)))
    return out, {k: sorted(v) for k, v in sizes.items()}, defined


def differs(body, target, relocs):
    mask = {o + i for o, *_ in relocs for i in range(4)}
    return [i for i in range(len(target)) if i not in mask and body[i] != target[i]]


def measure(image, directory):
    builds, sizes, defined = compiled(directory)
    text = image['text']
    blob, records, wrong = b'', [], {}
    for f in FUNCS:
        off = text[4] + f['start'] - text[3]
        target = image['elf'].data[off:off + f['size']]
        good = [b for b in builds[f['key']] if not differs(b['body'], target, b['relocs'])]
        wrong[f['key']] = sorted(len(differs(b['body'], target, b['relocs'])) for b in builds[f['key']] if b not in good)
        one, = good
        _, rows = tcp.target_body(image, dict(f, body=tcp.sha(target)))
        assert rows == one['rows'], f['key']
        eh = image['elf'].sections[image['elf'].index('.eh_frame')]
        data = image['elf'].blob(image['elf'].index('.eh_frame'))
        cfi = unwind(data, lambda p: eh[3] + p + 8 + struct.unpack_from('<i', data, p + 8)[0] == f['start'])
        assert cfi == one['cfi'], (f['key'], cfi, one['cfi'])
        placed, fields, stats = tcp.place(f, image, target, one)
        assert placed == target
        masked = {o + i for o, *_ in one['relocs'] for i in range(4)}
        for i in set(range(f['size'])) - masked:
            bad = bytearray(one['body'])
            bad[i] ^= 1
            assert differs(bad, target, one['relocs']) == [i]
        records.append(dict(
            function=f['key'], component='transport', start=f['start'], end=f['start'] + f['size'],
            symbol=one['name'], source_offset=len(blob), target_body_sha256=tcp.sha(target),
            source_body_sha256=tcp.sha(one['body']), fixed_bytes=f['size'] - len(masked),
            raw_equal_bytes=stats['raw_equal'], call_sites=rows, cfa_program=cfi[0],
            relocations=[dict(offset=o, kind=k, addend=a) for o, k, _, a, _ in one['relocs']], bindings=fields,
            callees=callees(image, defined, fields, one['home'])))
        blob += one['body']
    return blob, dict(target_sha256=tcp.SHA, records=records, sizes=sizes, other_same_size=wrong)


def register(document):
    reg = load('forwarders', 'RE-012-node115-channel-forwarder-workers/rebuild.py')
    reg.PACKET = reg.LINK.PACKET = HERE
    reg.LINK.REL, reg.LINK.ID = HERE.relative_to(ROOT).as_posix(), 'transport-exchange'
    reg.LINK.FUNCTIONS = {f['key']: (f['start'], f['label']) for f in FUNCS}
    reg.SHARD = ROOT / 'research/byte-windows/fp-transport.json'
    pretty = reg.SHARD.read_text(encoding="utf-8").startswith('{\n  "schema_version"')
    reg.register(document)
    shard = json.loads(reg.SHARD.read_text(encoding="utf-8"))
    for f in FUNCS:
        if f['dependency']:
            row, = (w for w in shard['windows'] if w['id'] == f"node115-fp-transport-exchange-{f['start']:x}")
            row.update(dependency=f['dependency'], dependency_identity='vendored-crates:tokio',
                       source_kind='published-crate rebuild')
    reg.SHARD.write_text(json.dumps(shard, indent=2) + '\n' if pretty else
                         json.dumps(shard, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('builds', nargs=2)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    image = tcp.target_image()
    blob, document = measure(image, args.builds[0])
    assert (blob, document) == measure(image, args.builds[1]), 'two builds'
    for name, data in (('rebuilt.bin', blob), ('records.json', (json.dumps(document, indent=1) + '\n').encode())):
        if args.write:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data, name
    if args.register:
        register(document)
    print(HERE.name, tcp.SHA, 'two builds agree')
    for r in document['records']:
        print('%-13s %#x size %d fixed %d/%d raw %d fields %d referents %d call sites %d, CFA program equal; '
              'compiled sizes %s, other bodies of this size differ in %s fixed bytes' % (
                  r['function'], r['start'], r['end'] - r['start'], r['fixed_bytes'], r['fixed_bytes'], r['raw_equal_bytes'],
                  len(r['relocations']), len({(b['kind'], b['target']) for b in r['bindings']}), len(r['call_sites']),
                  document['sizes'][r['function']], document['other_same_size'][r['function']]))
        print('   callees, node size/model size/differing fixed bytes:', ', '.join(
            '%s %s' % (va, '%d/%d/%s' % (n, m, d) if m else '%d not built' % n) for va, (n, m, d) in r['callees'].items()))
    print('every fixed byte changed alone is rejected')


if __name__ == '__main__':
    main()
