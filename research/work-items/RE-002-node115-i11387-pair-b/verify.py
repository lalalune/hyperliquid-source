"""MIT. RE-002 #11387. Run at repository root. A directory argument exports a fresh compiler record."""
import hashlib, json, mmap, re, runpy, struct, subprocess, sys, tarfile, tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
TABLE = HERE.parent / 'RE-002-i11387-crate-version-table'
PROJECT = Path('src/node115-risk-outcome-rmp')
NODE = Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
P, I = 'primitive-types', 'impl-serde'
ROOT, DEC, VIS, HEX = 0x285fb20, 0x1feed00, 0x26fa180, 0x2eabce0
# (function symbol marker, extent, .eh_frame offset, ordered placement hypotheses)
CASES = {
    ROOT: ('4U256', 251, 0xbbafc, [DEC, 0x64df508, 0x643def8, 0x64df570]),
    DEC: ('15deserialize_str', 503, 0x425f54, [
        0x5db86c, VIS, VIS, 0x64df508, 0x64df4a0, 0x64df508, 0x21d8eb0,
        0x64366f0, 0x17fbb40, 0x64366f0, 0x17fbb40, 0x6427948, 0x21df0a0,
        0x64df4a0, 0x63f0a50, 0x21d8eb0, 0x63f0a50, 0x64df4c0]),
    VIS: ('9visit_str', 288, 0x9fe20, [
        0x64e0bd0, 0x18bddf0, 0x64366f0, 0x17fbb40, 0x6437960,
        0x64df870, 0x6437978, 0x64df870, 0x6437948, 0x64df870]),
    HEX: ('12from_hex_raw', 496, 0xf7f78, [
        0x6460b90, 0x64df520, 0x6460b78, 0x64df620, 0x6460b60, 0x64df520]),
}
GOT = {0x64e0bd0: HEX, 0x64df570: 0x16817e0, 0x64df870: 0x1681dc0,
       0x64df520: 0x1681da0, 0x64df620: 0x1680cbf, 0x64df4a0: 0x635de30,
       0x64df4c0: 0x1680cab, 0x6427960: 0x26a1990, 0x6436708: 0x26a1990}


def need(ok, label):
    if not ok:
        raise ValueError(label)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def load(path, digest):
    b = path.read_bytes()
    need(sha(b) == digest, path)
    return json.loads(b)


def published_inputs(crates):
    """Verify both sparse-index snapshots and compiled upstream sources, offline."""
    reg = Path.home() / '.cargo/registry'
    edges = {}
    for name, version in [(P, '0.12.2'), (I, '0.4.0')]:
        info = crates[name]
        index = next(reg.glob(f'index/index.crates.io-*/.cache/{name[:2]}/{name[2:4]}/{name}'))
        lines = [v for v in index.read_bytes().split(b'\0') if v.startswith(b'{')][:info['releases_tested']]
        need(sha(b'\n'.join(lines) + b'\n') == info['index_sha256'], 'index ' + name)
        for line in lines:
            rec = json.loads(line)
            v = rec['vers']
            if v in info['fits']:
                need(rec['cksum'] == info['fitting_releases'][v]['sha256'], 'archive pin')
                if name == P:
                    dep, = [d for d in rec['deps'] if d['name'] == I and d['kind'] == 'normal']
                    need(dep['optional'], 'optional edge')
                    edges[v] = dep['req']
        tag = name + '-' + version
        archive = reg / 'cache' / index.parents[3].name / (tag + '.crate')
        need(sha(archive.read_bytes()) == info['fitting_releases'][version]['sha256'], tag)
        with tarfile.open(archive) as tar:
            for entry in tar:
                if entry.name.startswith(tag + '/src/') and entry.isfile():
                    need(tar.extractfile(entry).read() == (PROJECT / 'vendor' / entry.name).read_bytes(), entry.name)
    return edges


def name_of(sym):
    name = subprocess.check_output(['c++filt', '-s', 'rust', sym], text=True).strip()
    return re.sub(r'\[[0-9a-f]+\]|\.llvm\.\d+$', '', name)


def extract(directory):
    Obj = runpy.run_path(str(HERE.parent / 'RE-002-i11389-log-noplogger/extract.py'))['Object']
    bodies, controls, locations = {}, {}, {}
    for path in sorted(directory.glob('probe.*rcgu.o')):
        if not path.name.startswith(('probe.probe.', 'probe.impl_serde-')):
            continue
        obj = Obj(path)
        for sym, sec, start, size in obj.symbols:
            if not size or not obj.names[sec].startswith('.text.'):
                continue
            code = obj.body(sec)
            if '4H256' in sym or '4U128' in sym:
                controls[name_of(sym)] = [size, sha(code)]
            for va, (key, length, _, dests) in CASES.items():
                if key not in sym:
                    continue
                need(start == 0 and size == len(code) == length and hex(va) not in bodies, key)
                fields = []
                for (off, info, add), dst in zip(obj.relocations[sec], dests, strict=True):
                    label, index, _, _ = obj.symbols[info >> 32]
                    kind = info & 0xffffffff
                    label = name_of(label) if kind != 2 else 'data'
                    if kind == 2 and index:
                        data = obj.body(index)
                        if len(data) == 24:
                            (at, link, a), = obj.relocations[index]
                            need((at, link & 0xffffffff) == (0, 1), 'Location pointer')
                            _, j, pos, _ = obj.symbols[link >> 32]
                            n, line, col = struct.unpack_from('<QII', data, 8)
                            filename = obj.body(j)[pos+a:pos+a+n].decode()
                            locations[hex(dst)] = [filename, line, col]
                        elif len(data) == 16:
                            need(dst == 0x5db86c and data == bytes(16), 'switch')
                            switch = []
                            for k, inf, a in obj.relocations[index]:
                                need(inf & 0xffffffff == 2 and obj.symbols[inf >> 32][1] == sec, 'switch target')
                                switch.append([k, a])
                        else:
                            need(len(data) == 32 and '8Expected3fmt' in obj.relocs(index)[0]['symbol'], 'Expected')
                    fields.append([off, kind, add, label])
                bodies[hex(va)] = dict(symbol=name_of(sym), raw=code.hex(), rela=fields)
    features = {}
    for crate in ('primitive_types', 'impl_serde', 'serde', 'rmp_serde'):
        fp, = directory.glob(f'build/x86_64-unknown-linux-gnu/release/.fingerprint/*/lib-{crate}.json')
        features[crate] = json.loads(json.loads(fp.read_text())['features'])
    return dict(bodies=bodies, controls=controls, locations=locations, switch=switch, features=features)


def frame(b, va, n, fde, registry):
    off = 0xca6ed8 + fde
    size, cie, delta, extent = struct.unpack_from('<IIiI', b, off)
    need(size >= 12 and off + 4 - cie in (0xca6ed8, 0xca6ed8 + 0x39672c)
         and off + 8 + delta == va and extent == n, 'FDE ' + hex(va))
    actual = b[va-4096:va-4096+n]
    with open(registry, 'rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        i = m.find(f'"start":{va},"end":{va+n},'.encode())
        need(i >= 0 and sha(actual).encode() in m[i:i+160], 'registry ' + hex(va))
    return actual


def compare(va, body, target):
    code = bytes.fromhex(body['raw'])
    fixed = bytearray(code)
    for (p, k, add, symbol), dst in zip(body['rela'], CASES[va][3], strict=True):
        need(k in (2, 4, 9) and add == -4 and fixed[p:p+4] == bytes(4), 'RELA field')
        if dst in (DEC, VIS, 0x64e0bd0):
            to = HEX if dst == 0x64e0bd0 else dst
            need(symbol == records['bodies'][hex(to)]['symbol'], 'symbol edge')
            need((k == 4 and code[p-1] == 0xe8) if to != HEX else
                 (k == 9 and code[p-2:p] == b'\xff\x15'), 'call encoding')
        struct.pack_into('<i', fixed, p, dst + add - va - p)
    need(fixed == target, 'placed body ' + hex(va))
    return sum(x == y for x, y in zip(code, target, strict=True))


def compatible(edges, children):
    # All three indexed requirements are caret ranges in major zero with nonzero minor.
    pairs = []
    for v in pub['crates'][P]['fits']:
        req = edges[v]
        need(req in ('^0.3.1', '^0.4.0'), 'known requirement')
        major, minor, patch = map(int, req[1:].split('.'))
        for w in children:
            x, y, z = map(int, w.split('.'))
            if (x, y) == (major, minor) and z >= patch:
                pairs.append([v, w])
    return pairs


def check(b):
    need(sha(b) == SHA == records['target'] == table['target_sha256'] == pub['target_sha256'], 'node #115')
    rela = {v: (kind, a) for v, kind, a in struct.iter_unpack('<QQq', b[0x6be8:0x16a8b0])}
    need(all(rela[v] == (8, to) for v, to in GOT.items()), 'RELATIVE bindings')
    sym = struct.unpack_from('<I', b, 0x340 + 7*24)[0]
    need(rela[0x64df508] == (7 << 32 | 6, 0) and b[0x3af0+sym:0x3af7+sym] == b'memcpy\0', 'memcpy')
    for name in (P, I):
        row, = [r for r in table['rows'] if r['directory'] == name]
        ev = row['evidence']
        path = int(ev['example']['path_va'], 16)
        positions = set()
        refs = [(v, a) for v, (k, a) in rela.items() if k == 8 and a == path]
        for v, a in refs:
            ptr, length, line, col = struct.unpack_from('<QQII', b, v-8192)
            need(not ptr and b[a:a+length].endswith(f"/z_vendor/{name}/{ev['example']['file']}".encode()), name)
            positions.add((ev['example']['file'], line, col))
        need(len(refs) == ev['descriptors'] and sha(json.dumps(sorted(positions)).encode()) == ev['positions_sha256'], name)
        need(row['published']['fits'] == pub['crates'][name]['fits'], name + ' pre-filter fits')
    for dest, (source, line, col) in records['locations'].items():
        v = int(dest, 16)
        ptr, length, l, c = struct.unpack_from('<QQII', b, v-8192)
        kind, a = rela[v]
        suffix = source.replace('vendor/primitive-types-0.12.2/', '/z_vendor/primitive-types/').replace(
            'vendor/impl-serde-0.4.0/', '/z_vendor/impl-serde/')
        need((ptr, kind, l, c) == (0, 8, line, col) and b[a:a+length].decode().endswith(suffix), 'Location')
    need(set(records['locations']) == set(map(hex, (0x643def8, 0x6437948, 0x6437960,
         0x6437978, 0x6460b60, 0x6460b78, 0x6460b90))), 'Location bindings')
    need(records['switch'] == [[0,48],[4,229],[8,103],[12,176]], 'data')
    switch = b''.join(struct.pack('<i', DEC + a - k - 0x5db86c) for k, a in records['switch'])
    need(switch == b[0x5db86c:0x5db87c], 'four jump slots')
    # ByteBuf and Bytes must each reach their own success copy, not a string arm.
    for k, site in [(8, 0x1feee1b), (12, 0x1feee4c)]:
        need(switch[k:k+4] != switch[k-8:k-4], 'collapsed byte arm')
        insn = b[site-4096:site-4096+6]
        need(insn == b'\xff\x15' + struct.pack('<i', 0x64df508-site-6), 'copy import')
    records['switch_hex'] = switch.hex()
    records['slot_addends'] = {hex(k):hex(v) for k, v in GOT.items()}
    dep = 'research/byte-windows/deps-wave-3929.json'
    vend = 'research/byte-windows/dep-vendored-crates-01.json'
    caller = frame(b, 0x20c5820, 4276, 0x42c118, dep)
    need(caller[2315:2320] == b'\xe8' + struct.pack('<i', ROOT - 0x20c6130), 'caller')
    flips = 0
    for (va, (_, n, fde, dst)), reg in zip(CASES.items(), ['research/byte-windows.json', dep, vend, vend]):
        target = frame(b, va, n, fde, reg)
        body = records['bodies'][hex(va)]
        raw = compare(va, body, target)
        for pos in [0, n-1, *(x[0] for x in body['rela'])]:
            changed = bytearray(target)
            changed[pos] ^= 1
            try:
                compare(va, body, changed)
            except ValueError:
                flips += 1
            else:
                raise ValueError('accepted mutation')
        body.update(target_hex=target.hex(), destinations=list(map(hex, dst)), raw_equal=raw,
                    fixed_equal=n-4*len(dst), extent=n, fde_offset=hex(fde))
    need(sorted(v[0] for v in records['controls'].values()) == [143, 205], 'non-U256 extents')
    need(records['features']['primitive_types'] == ['impl-serde'], 'feature')
    need(records['edges'] == {'0.7.3':'^0.3.1','0.12.1':'^0.4.0','0.12.2':'^0.4.0'}, 'requirements')
    pairs = compatible(records['edges'], pub['crates'][I]['fits'])
    need(compatible(records['edges'], ['0.3.0', '0.3.1', '0.3.2']) ==
         [['0.7.3','0.3.1'], ['0.7.3','0.3.2']], 'old range control')
    records['public'] = {name: pub['crates'][name]['fitting_releases'] for name in (P,I)}
    need(pairs == [['0.12.1','0.4.0'],['0.12.2','0.4.0']], 'conditional intersection')
    lock = tomllib.loads(Path('src/hl-node/Cargo.lock').read_text())['package']
    records.update(pairs=pairs, rejected_flips=flips, lock={x:[p['version'] for p in lock if p['name']==x] for x in (P,I)})


pub = load(TABLE/'published.json', '50675ae7dedc10b7c468ebb012dcba68127f888fb645ca89207b7342a05633e0')
table = load(TABLE/'table.json', '3f467844f1039f3e282f83bdbc72440feb3d83ad2f64b0820ab7a094f0b5c22c')
fresh = len(sys.argv) == 2
if fresh:
    records = extract(Path(sys.argv[1]))
    records.update(target=SHA, edges=published_inputs(pub['crates']))
else:
    original = (HERE/'records.json').read_text()
    records = json.loads(original)
with NODE.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as image:
    check(image)
out = json.dumps(records, sort_keys=True, indent=1) + '\n'
if fresh:
    sys.stdout.write(out)
else:
    need(out == original, 'record drift')
    print('RE-002 #11387', SHA)
    for a, r in records['bodies'].items():
        print(a, 'extent', r['extent'], 'raw', r['raw_equal'], 'fixed', r['fixed_equal'], 'fields', len(r['rela']))
    print('PASS four full FDEs, seven Locations, four switch slots, rejected mutations', records['rejected_flips'])
    print('Public pairs conditional on the observed edge', records['pairs'], 'hl-node lock', records['lock'])
