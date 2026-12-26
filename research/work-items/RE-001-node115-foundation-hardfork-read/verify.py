"""RE-001 #3906. Relocation-qualified comparison of the hardfork_hashes read counter 0x5647720.

Reuses the RE-012 replay-counter probe (read.rs, related.rs) and its checker; hashes.rs adds one
reader instance. Static only: the node is read as bytes, the probe is compiled and never run.
"""
import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PKG = HERE.relative_to(Path.cwd()).as_posix()
sys.path[:0] = ['research/work-items/RE-012-node115-replay-counter-5647da0']
import census  # noqa: E402  (adds tools and the RE-002 reader helpers to sys.path)
from census import bp, readers, require, eh_frame_records  # noqa: E402

HASHES, PAYLOAD_DROP, DISPATCH, CALLER = 0x5647720, 0x5637a00, 0x4e46b50, 0x5a34472
SIZE = 1656
WINDOW = 'node115-foundation-hardfork-read-5647720'
SHARD = 'research/byte-windows/fp-foundation.json'


def extract(path):
    """Model, relocations, FDE and LSDA of probe::hashes; also the payload drop model."""
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        for p in path.glob('driver.probe.*.o'):
            (Path(tmp) / p.name).symlink_to(p.resolve())
        objects = readers.Objects(Path(tmp))
        models = list(objects.functions())
        out = {}
        for role, va in [('hashes', HASHES), ('drop_in_place::<Hashes>', PAYLOAD_DROP)]:
            found = [m for m in models if m['role'] == role]
            if not found:
                out[va] = None
                continue
            m, = found
            (obj, symbol), = [(f, s) for f in objects.files for s in f['symbols']
                              if s['st_info']['type'] == 'STT_FUNC' and objects.role(f, s) == role
                              and s['st_size'] == len(m['body']) // 2]
            sec = symbol['st_shndx']
            require(objects.data(obj, sec).hex() == m['body'], 'symbol extent')
            relocs = []
            for off, r in sorted(obj['relocs'][sec].items()):
                ref = obj['symbols'][r['r_info_sym']]
                relocs.append(dict(offset=off, width=4, kind=r['r_info_type'],
                                   addend=r['r_addend'], symbol=objects.name(obj, ref)))
            eh = obj['elf'].get_section_index('.eh_frame')
            lsda = obj['elf'].get_section_index('.gcc_except_table.' + symbol.name)
            pointers = {}
            for off, r in obj['relocs'][eh].items():
                idx = obj['symbols'][r['r_info_sym']]['st_shndx']
                if idx == sec or (lsda is not None and idx == lsda):
                    require(idx not in pointers and r['r_info_type'] == 2 and not r['r_addend'], 'FDE reloc')
                    pointers[idx] = off
            start = pointers[sec] - 8
            out[va] = dict(model=m, symbol=symbol.name, relocations=relocs,
                           fde=census.record(objects.data(obj, eh), start).hex(),
                           lsda='' if lsda is None else objects.data(obj, lsda).hex())
    return out


def destinations(image, va, model):
    code = image.read(va, len(model['body']) // 2, '.text')
    return [va + f['offset'] + 4 + struct.unpack_from('<i', code, f['offset'])[0] for f in model['fields']]


EXPECTED_OFFLINE_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', '3.12.3 pyelftools 0.33', '== build a', '0000000000000000 0000000000000030 t core::ptr::drop_in_place::<probe::Output>', '0000000000000000 000000000000065e T probe::read', '0000000000000000 0000000000000080 T probe::dispatch', '== build b', '0000000000000000 0000000000000030 t core::ptr::drop_in_place::<probe::Output>', '0000000000000000 000000000000065e T probe::read', '0000000000000000 0000000000000080 T probe::dispatch', '== control nosink', '0000000000000000 0000000000000030 t core::ptr::drop_in_place::<probe::Output>', '0000000000000000 000000000000065e T probe::read', '0000000000000000 0000000000000080 T probe::dispatch', 'a 0000000000000000 0000000000000030 t core::ptr::drop_in_place::<probe::Hashes>', 'a 0000000000000000 0000000000000678 T probe::hashes', 'b 0000000000000000 0000000000000030 t core::ptr::drop_in_place::<probe::Hashes>', 'b 0000000000000000 0000000000000678 T probe::hashes', 'n 0000000000000000 000000000000003b t core::ptr::drop_in_place::<core::option::Option<probe::Hashes>>', 'n 0000000000000000 000000000000067f T probe::hashes', '== verify with builds', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'Two builds agree', "40 destinations equal 0x5647da0 with {'0x4e45700': '0x4e46b50', '0x562a660': '0x5637a00'} and one landing pad fewer", '0x5647720 1526 / 1656 raw, 40 bound, 1496 unmasked, LSDA 68 rejected 1656 flips + 2 lengths', 'payload drop 0x5637a00 equals drop_in_place::<Hashes> outside 2 GOT fields', 'Rejected control without a second payload owner: 1663 vs 1656 53286eae7ad51cbf0be8312df08131b75e9237d3d7d03b480edaf99653714d37', 'registered node115-foundation-hardfork-read-5647720 in research/byte-windows/fp-foundation.json', '== verify stored', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', "40 destinations equal 0x5647da0 with {'0x4e45700': '0x4e46b50', '0x562a660': '0x5637a00'} and one landing pad fewer", '0x5647720 1526 / 1656 raw, 40 bound, 1496 unmasked, LSDA 68 rejected 1656 flips + 2 lengths', 'registered node115-foundation-hardfork-read-5647720 in research/byte-windows/fp-foundation.json', '== test', '2 passed in 3.33s']

def offline_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    p = argparse.ArgumentParser()
    p.add_argument('--builds', nargs=2, type=Path)
    p.add_argument('--nosink', type=Path, help='control build without the second payload owner')
    p.add_argument('--write', action='store_true', help='rewrite records.json/body.bin and register')
    args = p.parse_args()
    if not __debug__:
        raise SystemExit('checks require assertions')
    image = readers.Image()
    require(bp.digest(image.data) == readers.SHA, 'node #115')
    print(readers.SHA)
    cies, frames = eh_frame_records(image.data)
    report, binary = HERE / 'records.json', HERE / 'body.bin'
    if args.builds:
        a, b = args.builds
        models = extract(a)
        require(a.resolve() != b.resolve() and models == extract(b), 'build drift')
        print('Two builds agree')
        source = models[HASHES]
    else:
        require(not args.write, 'supply two builds')
        source = json.loads(report.read_bytes())['record']['source']
    m = source['model']
    # Destinations are read from the node, then bound by census.check (literals, Location,
    # vtable words, GOT slots, imports and FDE starts). They must equal those of the
    # registered sibling reader 0x5647da0 except the dispatcher and the payload drop, and
    # except that the sibling's second (drop, _Unwind_Resume) landing pad is shared here
    # behind the inlined Option niche test.
    dests = destinations(image, HASHES, m)
    sibling = list(census.CASES[census.READ][3])
    require(sibling[33:37] == [census.DROP, 0x63f0a50] * 2, 'sibling landing pads')
    del sibling[35:37]
    swap = {0x4e45700: DISPATCH, census.DROP: PAYLOAD_DROP}
    require(dests == [swap.get(d, d) for d in sibling], 'sibling destinations')
    print(len(dests), 'destinations equal 0x5647da0 with', {hex(k): hex(v) for k, v in swap.items()},
          'and one landing pad fewer')
    frame, = [f for f in frames if f['start'] == HASHES]
    n = len(bytes.fromhex(source['lsda']))
    census.CASES[HASHES] = (SIZE, CALLER, n, dests)
    row = census.check(image, cies, frames, HASHES, source)
    # The node's payload drop 0x5637a00 (registered elsewhere as an FDE twin) equals the
    # probe's drop_in_place::<Hashes>: bytes outside the two GOT fields and both slots.
    if args.builds:
        drop = models[PAYLOAD_DROP]['model']
        code = image.read(PAYLOAD_DROP, 48, '.text')
        require(len(drop['body']) == 96 and readers.maps.same(drop, code)
                and destinations(image, PAYLOAD_DROP, drop) == [0x64df4a0, 0x64df4a0], 'payload drop')
        print('payload drop 0x5637a00 equals drop_in_place::<Hashes> outside 2 GOT fields')
    if args.nosink:
        other = extract(args.nosink)
        require(other[PAYLOAD_DROP] is None, 'control keeps payload drop')
        body = bytes.fromhex(other[HASHES]['model']['body'])
        require(len(body) != SIZE and not readers.maps.same(other[HASHES]['model'], image.read(HASHES, SIZE)),
                'control')
        print('Rejected control without a second payload owner:', len(body), 'vs', SIZE, bp.digest(body))
    payload = json.dumps(dict(target_sha256=readers.SHA, record=row), indent=2) + '\n'
    body = bytes.fromhex(m['body'])
    window = dict(
        id=WINDOW, component='foundation', target='node115',
        label='hardfork_hashes bucket_guard read counter (0x5647720), Option<128-byte> result layout stand-in',
        start=HASHES, end=HASHES + SIZE, source_kind='first-party clean-room rebuild',
        boundary_basis='Resolved caller, unique complete FDE, STT_FUNC, CFI and LSDA',
        target_body_sha256=row['target_sha256'], evidence=f'{PKG}/records.json',
        relocations=dict(path=f'{PKG}/records.json', pointer=['record', 'source', 'relocations']),
        source=dict(path=f'{PKG}/body.bin', encoding='binary', offset=0, length=SIZE,
                    body_sha256=row['source_sha256']))
    if args.write:
        report.write_text(payload)
        binary.write_bytes(body)
        register(window, {window['evidence']: bp.digest(payload.encode()),
                          window['source']['path']: bp.digest(body)})
    require(report.read_text() == payload and binary.read_bytes() == body, 'export drift')
    registry = bp.load_registry(Path.cwd())
    rows = [w for w in registry['windows'] if w['target'] == 'node115'
            and w['start'] < HASHES + SIZE and w['end'] > HASHES]
    require(rows == [window], 'registered window')
    require(registry['evidence_sha256'][window['evidence']] == bp.digest(payload.encode()) and
            registry['evidence_sha256'][window['source']['path']] == bp.digest(body), 'evidence pins')
    print('registered', WINDOW, 'in', SHARD)


def register(window, pins):
    index_path, shard_path = Path('research/byte-windows.json'), Path(SHARD)
    dump = lambda doc: json.dumps(doc, separators=(',', ':'), ensure_ascii=False) + '\n'
    index, shard = (json.loads(p.read_text(encoding='utf-8')) for p in (index_path, shard_path))
    require(dump(shard) == shard_path.read_text(encoding='utf-8'), 'shard round trip')
    require(dump(index) == index_path.read_text(encoding='utf-8'), 'index round trip')
    require(SHARD in index['shards'], 'listed shard')
    rows = shard['windows'] if isinstance(shard, dict) else shard
    rows[:] = [w for w in rows if w['id'] != window['id']] + [window]
    index.setdefault('evidence_sha256', {}).update(pins)
    shard_path.write_text(dump(shard), encoding='utf-8')
    index_path.write_text(dump(index), encoding='utf-8')


if __name__ == '__main__':
    main()
