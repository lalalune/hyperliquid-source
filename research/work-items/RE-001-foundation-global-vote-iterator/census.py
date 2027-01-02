"""RE-001 #3906. Check the two exits from the global vote iterator."""
from pathlib import Path
import json
import runpy
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
helper = runpy.run_path('research/work-items/RE-001-foundation-dual-loader/census.py')
v, guard, load = helper['v'], helper['guard'], helper['load']
fields, unwind = helper['fields'], helper['unwind']
WINDOW_PREFIX = 'node115-foundation-global-vote-iterator-'
DROP, ITER, PENDING, ROW = 0x1c5cfb0, 0x282b3d0, 0x1c56b50, 0x277c620
CASES = {DROP: 83}
RESUME, PANIC, FREE = 0x63f0a50, 0x64df4c0, 0x64df4a0
EDGES = [ITER, PENDING, PENDING, RESUME, PANIC]


def build_delta(records, bodies_sha, census_sha):
    row, = records
    if not (row['comparison']['relocation_qualified'] and (row['start'], row['end']) == (DROP, DROP+83)):
        raise AssertionError()
    code, evidence = [str(PACKET/name) for name in ('bodies.bin', 'census.json')]
    window = dict(id=WINDOW_PREFIX+'1c5cfb0', component='foundation', dependency='rust-core',
                  label='core drop_in_place glue for alloc DedupSortedIter, unit key and 272-byte vote state (0x1c5cfb0)',
                  target='node115', start=DROP, end=DROP+83, target_body_sha256=row['target_body_sha256'],
                  evidence=evidence, source_kind='rustc 1.95.0 sysroot-crate rebuild',
                  source=dict(path=code, encoding='binary', offset=0, length=83, body_sha256=bodies_sha),
                  boundary_basis='Full #115 .text FDE and post-ThinLTO STT_FUNC, CFI and LSDA checked',
                  relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={code: bodies_sha, evidence: census_sha})


def select(objects):
    pair, = [(o, f) for o in objects for f in o.funcs if '15DedupSortedIter' in f[0]
             and 'drop_in_place' in f[0] and '16VoteGlobalAction' in f[0]]
    return pair


def edge(objects, pair, i):
    owner, fn = pair
    _, kind, sym, add = fn[2][i]
    if not (kind == 4 and add == -4):
        raise AssertionError()
    label = sym.name or owner.sections[sym['st_shndx']].name
    return helper['resolve'](objects, owner, label)


def main(root):
    if not (__debug__):
        raise AssertionError()
    t = v.state.Target()
    if not (v.sha(t.raw) == v.SHA):
        raise AssertionError()
    print('RE-001 #3906 node #115', v.SHA)
    frames = v.eh_frame_records(t.raw)[1]
    index = {frame['start']: frame for frame in frames}
    with Path('artifacts/node/115/hl-node').open('rb') as file:
        elf = v.ELFFile(file)
        sec = elf.get_section_by_name('.text')
        text, base = sec.data(), sec['sh_addr']
        slot = RESUME+6+v.i32(t.read(RESUME, 6), 2)
        ref, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations() if r['r_offset'] == slot]
        if not (ref['r_info_type'] == 7 and ref['r_addend'] == 0):
            raise AssertionError()
        if not (elf.get_section_by_name('.dynsym').get_symbol(ref['r_info_sym']).name == '_Unwind_Resume'):
            raise AssertionError()
    if not (not (root/'a').samefile(root/'b')):
        raise AssertionError()
    objects, hashes = load(root/'a')
    if not (len(hashes) == 2 and hashes == load(root/'b')[1]):
        raise AssertionError()
    pair = select(objects)
    obj, fn = pair
    code = fn[1]
    if not (base <= DROP and DROP+83 == t.fde[DROP] <= base+len(text)):
        raise AssertionError()
    peers = guard['twins'](text, base, code, fields(fn), frames)
    if not ([p['start'] for p in peers] == [DROP, 0x34abea0, 0x4c325d0]):
        raise AssertionError()
    if not (peers[0]['slots'] == EDGES and all(p['slots'] != EDGES for p in peers[1:])):
        raise AssertionError()
    sites = guard['incoming'](text, base, DROP, frames)
    if not ([(x['caller'], x['site'], x['opcode']) for x in sites] == [(0x1d13820, 0x1d140ec, 'call')]):
        raise AssertionError()
    print('incoming', sites)
    if not (t.fde[0x1d13820] == 0x1d14101):
        raise AssertionError()
    bulk = helper['select'](objects)[1]
    if not (len(bulk[1]) == 2231):
        raise AssertionError()
    print('caller extent mismatch', len(bulk[1]), 2273)
    if not (t.rel[PANIC] == 0x1680cab and t.rel[FREE] == 0x635de30):
        raise AssertionError()
    if not (fn[2][3][2].name == '_Unwind_Resume' and 'panic_in_cleanup' in fn[2][4][2].name):
        raise AssertionError()
    raw = t.read(DROP, 83)
    if not ([(x, k, d, raw[x-1]) for x, k, _, d in fn[2]] == [
        (15, 4, -4, 0xe8), (46, 4, -4, 0xe9), (65, 4, -4, 0xe8),
        (73, 4, -4, 0xe8), (79, 9, -4, 0x15)]):
        raise AssertionError()
    if not (raw[77:79] == b'\xff\x15'):
        raise AssertionError()

    def measure(pair, addr, edges):
        o, f = pair
        data = helper['measure'](t, f, addr)
        if not (data['comparison']['relocation_qualified'] and data['destinations'] == edges):
            raise AssertionError()
        u = unwind(o, f, t, index[addr])
        if not (u['target_cfi'] == u['object_cfi'] and u['target_lsda'] == u['object_lsda']):
            raise AssertionError()
        data.update(unwind=u, frame=index[addr], start=addr, end=t.fde[addr])
        return data

    rec = measure(pair, DROP, EDGES)
    if not (len(rec['unwind']['target_lsda']) == 56):
        raise AssertionError()
    rec.update(target_body_sha256=rec['target_sha256'], source_body_sha256=rec['source_sha256'],
               callers=sites, source_offset=0)
    it = edge(objects, pair, 0)
    pending = edge(objects, pair, 1)
    if not (pending == edge(objects, pair, 2)):
        raise AssertionError()
    if not ('8IntoIter' in it[1][0] and '6option6Option' in pending[1][0]):
        raise AssertionError()
    if not (len(pending[1][1]) == 1009):
        raise AssertionError()
    print('pending extent mismatch', len(pending[1][1]), t.fde[PENDING]-PENDING)
    it_rec = measure(it, ITER, [ROW, FREE, ROW, FREE, RESUME, PANIC])
    row = edge(objects, it, 0)
    if not (row == edge(objects, it, 2) and 'drop_in_placeTuT' in row[1][0]):
        raise AssertionError()
    # Same comparison source, two distinct destination sets. No alternate credit.
    def row_edges(action, cleanup):
        return [action, 0x24fd190, FREE, 0x247fd40, FREE, RESUME, cleanup, RESUME, PANIC]

    active = measure(row, ROW, row_edges(0x27811a0, 0x277d0f0))
    alternate = measure(row, PENDING, row_edges(0x1c5df90, 0x1c57e40))
    queue = measure(edge(objects, row, 1), 0x24fd190, [
        0x24b47e0, 0x24acb80, 0x24b47e0, 0x24acb80, 0x24acb80, PANIC, 0x24aee20,
        PANIC, 0x24acb80, PANIC, 0x24aee20, 0x24b3510, RESUME, PANIC, PANIC])
    gaps = {}
    for i, dest, size in [(0, 0x27811a0, 785), (3, 0x247fd40, 166)]:
        f = edge(objects, row, i)[1]
        if not (len(f[1]) == size != t.fde[dest]-dest):
            raise AssertionError()
        gaps[hex(dest)] = [size, t.fde[dest]-dest, v.sha(f[1])]
    print('nested extent mismatches', gaps)
    wide, wide_hashes = load(root/'wide')
    other = select(wide)[1]
    if not (len(other[1]) == 83 and fields(other) == fields(fn)):
        raise AssertionError()
    miss = v.compare(other[1], raw, fields(other))
    if not (miss['non_relocation_difference_offsets'] == [10] and other[1][10] == 24 and raw[10] == 16):
        raise AssertionError()
    print('280-byte control', miss['raw_equal_bytes'], 'mismatch +10')

    def accepts(b):
        return (len(b) == 83 and v.compare(code, b, fields(fn))['relocation_qualified']
                and [guard['rel32'](b, DROP, x) for x, *_ in fn[2]] == EDGES)

    if not (accepts(raw)):
        raise AssertionError()
    for i in range(664):
        bad = bytearray(raw)
        bad[i//8] ^= 1 << (i%8)
        if not (not accepts(bad)):
            raise AssertionError()
    if not (not any(accepts(b) for b in (raw[:-1], raw+b'\0', t.read(DROP-1, 83), t.read(DROP+1, 83)))):
        raise AssertionError()
    print('rejected 664 bit mutations including redirects and four boundary controls')
    doc = dict(target_sha256=v.SHA, records=[rec], objects=hashes, peers=peers,
               iterator=it_rec, row=active, alternate=alternate, queue=queue, nested_gaps=gaps,
               pending_symbol=pending[1][0], pending_sha256=v.sha(pending[1][1]),
               wide_control=miss, wide_source=other[1].hex(), wide_objects=wide_hashes)
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', code)]:
        if '--write' in sys.argv:
            (PACKET/name).write_bytes(data)
        if not ((PACKET/name).read_bytes() == data):
            raise AssertionError()
        print(name, v.sha(data))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
