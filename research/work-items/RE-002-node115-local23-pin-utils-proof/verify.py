"""RE-002 #3929. Static ELF and offline licensed-source replay, from repo root."""
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import tarfile
import tempfile
import tomllib

import capstone as cs
from elftools.elf.elffile import ELFFile

ROOT = Path('research/work-items')
NET = Path('src/net-utils')
V = NET / 'vendor'
PIN = 'pin-utils-0.1.1'
OLD = 'futures-util-0.3.31'
NEW = 'futures-util-0.3.34'
SV = ROOT / 'RE-002-node115-thinlto-std-vendor-census/sv2'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.PIPE)


def toml(path):
    return tomllib.loads(path.read_text())


def sources(tmp):
    cache = Path.home() / '.cargo/registry/cache'
    lock = {p['name']: p for p in toml(SV / 'Cargo.lock')['package']}
    assert 'pin-utils' not in lock and lock['futures-util']['version'] == '0.3.34'
    archives = {
        PIN: '13bee6c73da26345c729282832b60b0363cf3dd9f4bfd81d8551b7a1c889a113',
        OLD: '9fa08315bb612088cc391249efdc3bc77536f16c91f6cf495e6fbe85b20a4a81',
        NEW: lock['futures-util']['checksum'],
        'hyper-0.14.29': 'f361cde2f109281a220d4307746cdfd5ee3f410da58a70377762396775634b33',
    }
    for name, digest in archives.items():
        archive = next(sorted(cache.glob(f'index.crates.io-*/{name}.crate')))
        assert sha(archive.read_bytes()) == digest
        with tarfile.open(archive) as t:
            if name in (PIN, OLD):
                files = {f.name.split('/', 1)[1]: t.extractfile(f).read()
                         for f in t if f.isfile() and f.name.startswith(name + '/src/')}
                assert files == {str(p.relative_to(V / name)): p.read_bytes()
                                 for p in sorted((V / name / 'src').rglob('*')) if p.is_file()}
                assert (V / name / 'Cargo.toml').read_bytes() == t.extractfile(name + '/Cargo.toml').read()
            elif name == NEW:
                t.extractall(tmp, filter='data')
            else:
                dispatch = t.extractfile(name + '/src/client/dispatch.rs').read()
                h1 = t.extractfile(name + '/src/proto/h1/dispatch.rs').read()
                assert b'match self.inner.recv().now_or_never()' in dispatch
                assert re.search(rb'self.rx.close\(\);\s+if let Some\(\(req, cb\)\) = self.rx.try_recv', h1)
        print('archive', name, digest)
    assert toml(V / OLD / 'Cargo.toml')['dependencies']['pin-utils'] == {'version': '0.1.0'}
    assert 'features' not in toml(V / PIN / 'Cargo.toml')
    assert 'pin-utils' not in toml(tmp / NEW / 'Cargo.toml')['dependencies']
    cargo = ['cargo', '+1.95.0', 'tree', '--locked', '--offline', '--manifest-path', NET / 'Cargo.toml']
    assert 'pin-utils v' not in run(*cargo)
    tree = run(*cargo, '--features', 'peer-stream', '-i', 'pin-utils', '--prefix', 'none')
    assert [line.split(' (')[0] for line in tree.splitlines()] == [
        'pin-utils v0.1.1', 'futures-util v0.3.31', 'net-utils v0.1.0']
    peer = (NET / 'src/tcp/peer.rs').read_text()
    assert 'Box::pin(unfold(' in peer and 'ticks.next()' in peer and 'now_or_never' not in peer
    print('default absent; peer-stream -> futures-util 0.3.31 -> pin-utils 0.1.1; sv2 absent')
    rust = ['rustc', '+1.95.0', '--target=x86_64-unknown-linux-gnu']
    print(run(*rust, '-V').strip())
    deps = {}
    for d in [PIN, 'futures-core-0.3.34', 'futures-task-0.3.34', 'pin-project-lite-0.2.19']:
        pkg = toml(V / d / 'Cargo.toml')['package']
        crate = pkg['name'].replace('-', '_')
        run(*rust, '--crate-name', crate, '--edition', pkg['edition'], '--crate-type=rlib',
            '--out-dir', tmp, V / d / 'src/lib.rs')
        deps[crate] = tmp / f'lib{crate}.rlib'
    for path, macro, chain in [
        (V / OLD, 'pin_mut!(this)', ['_5 = move _1;', '_6 = move _5;', '_8 = &mut _6;',
                                    '_7 = Pin::<&mut Self> { pointer: copy _8 };', 'poll(move _7, move _10)']),
        (tmp / NEW, 'pin!(self)', ['_6 = move _1;', '_7 = &mut _6;',
                                 '_5 = Pin::<&mut Self> { pointer: copy _7 };', 'poll(move _5, move _9)'])
    ]:
        assert macro in (path / 'src/future/future/mod.rs').read_text()
        ext = [arg for k, v in deps.items() if k != 'pin_utils' or path.name == OLD
               for arg in ('--extern', f'{k}={v}')]
        out = tmp / 'util.mir'
        run(*rust, '--edition=2018', '--crate-type=lib', '--crate-name=futures_util',
            '--emit=mir', '-Copt-level=3', '-Coverflow-checks=yes', *ext, path / 'src/lib.rs', '-o', out)
        body = out.read_text().split('fn FutureExt::now_or_never(', 1)[1].split('\n}', 1)[0]
        assert body.count('<Self as Future>::poll(') == 1
        assert '>::None;' in body and '>::Some(' in body
        pos = 0
        for token in chain:
            pos = body.index(token, pos) + len(token)
        print(path.name, macro, 'MIR', ' '.join(chain))


if not __debug__:
    raise RuntimeError('run without -O')
raw = Path('artifacts/node/115/hl-node').read_bytes()
assert sha(raw) == TARGET
print('RE-002 #3929 node115', TARGET)
elf = ELFFile(io.BytesIO(raw))
assert elf['e_machine'] == 'EM_X86_64'
inv = json.loads((ROOT / 'RE-002-node115-vendor-inventory/inventory.json').read_text())
prov = json.loads((ROOT / 'RE-002-build-provenance/provenance-115.json').read_text())
assert inv['target']['sha256'] == prov['sha256'] == TARGET
files = next(r['source_files'] for r in inv['vendored'] if r['directory'] == 'futures-util')
fact = next(r for r in prov['facts'] if r['value'] == {'dir': 'futures-util', 'version_in_path': None})
prefix = b'z_vendor/futures-util/'
assert raw.count(prefix) == len(files) == fact['evidence']['occurrences'] == 8
assert all(prefix + f.encode() in raw for f in files)
assert not any(p in raw for p in (b'pin-utils', b'pin_utils'))
print('8 futures-util paths; no literal pin-utils or pin_utils')
with tempfile.TemporaryDirectory(dir='work') as scratch:
    sources(Path(scratch))
assert raw.index(prefix) == int(fact['evidence']['file_offset'], 16)
text = elf.get_section_by_name('.text')
ro = elf.get_section_by_name('.rodata')
rel = {a: v for a, k, v in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
       if k == 8}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
print('capstone', cs.__version__)
link = ROOT / 'RE-002-node115-thinlto-external-slots-link'
wave = ROOT / 'RE-002-node115-thinlto-wave4-census'
linked = json.loads((link / 'linked-comparison.json').read_text())['records']
original = json.loads((wave / 'census.json').read_text())['records']
code = (link / 'linked-code.bin').read_bytes()
unlinked = (wave / 'bodies.bin').read_bytes()
catalogue = {r['start']: r for r in json.loads(Path('research/catalogue/byte-coverage.json').read_text())['windows']}
index = {}
with open('work/index/node-115-fde.tsv') as f:
    next(f)
    for line in f:
        fields = line.split()
        index[int(fields[0], 16)] = (int(fields[2]), int(fields[4], 16))


def read(a, n):
    off, = elf.address_offsets(a, n)
    return raw[off:off+n]


def body(a, label=None):
    n, fde = index[a]
    size, cie_delta, delta, length = struct.unpack('<IIiI', read(fde, 16))
    assert size >= 12 and fde + 8 + delta == a and length == n
    assert read(fde + 4 - cie_delta + 4, 4) == bytes(4)
    assert text['sh_addr'] <= a < a+n <= text['sh_addr'] + text['sh_size']
    data = read(a, n)
    if label:
        row = catalogue[a]
        assert label in row['label'] and row['end'] == a+n and row['target_body_sha256'] == sha(data)
    return data


def calls(a, label=None):
    data = body(a, label)
    ins = list(md.disasm(data, a))
    assert ins[-1].address + ins[-1].size == a + len(data)
    return {i.address: i.operands[0].imm for i in ins if i.bytes[0] == 0xe8 and i.mnemonic == 'call'}


def rip(a):
    i = next(md.disasm(read(a, 15), a))
    mem, = [o.mem for o in i.operands if o.type == cs.CS_OP_MEM]
    assert mem.base == cs.x86.X86_REG_RIP
    return a + i.size + mem.disp


def panic_slot(fn, message):
    data = body(fn, 'panic_const_async_fn_resumed')
    assert len(data) == 25 and read(rip(fn+7), len(message)) == message
    slot, = [s for s, dest in rel.items() if dest == fn]
    return slot


def table(a):
    # Four states: entry, completed, poisoned, suspended. Search independently of the LEA.
    table_targets = (0x49, 0xb2, 0xa3, 0x4e)
    start = ro['sh_addr']
    cells = memoryview(ro.data()).cast('i')
    candidates = [start + 4*i for i, val in enumerate(cells) if start + 4*i + val == a+0x49]
    addr, = [t for t in candidates if all(t + v == a + off for v, off in
                                         zip(struct.unpack('<4i', read(t, 16)), table_targets))]
    return addr


def check_fields(data, a, expected):
    for off, dest in expected.items():
        if struct.unpack_from('<i', data, off)[0] != dest - (a + off + 4):
            raise ValueError(off)


def compare(parent, caller, peer, clone, a):
    print('FDEs parent/recv_msg/poll_recv/now_or_never', *(hex(x) for x in (parent, caller, peer, a)))
    edges = calls(parent)
    assert peer in edges.values() and caller in edges.values()
    print('parent calls', ' '.join(f'{k:x}->{v:x}' for k, v in edges.items() if v in (peer, caller)))
    site, = [k for k, dest in calls(caller, 'recv_msg').items() if dest == a]
    pre = read(site-32, 32)
    assert pre == bytes.fromhex('48899c2490000000 c68424a000000000 488dbc24b0010000 488db42490000000')
    assert read(site+5, 12) == bytes.fromhex('488b9c24c0020000 4883fb02')
    assert read(site+17, 1) == b'\x77' or read(site+17, 2) == b'\x0f\x87'
    print('state=0 input=rsp+90 result=rsp+1b0 tag@+110 ja 2', hex(site), read(site-32, 55).hex())
    # Select Rx via the other branch, never via now_or_never's call operand.
    peer_site, rx = next(iter(calls(peer, 'poll_recv').items()))
    helper = body(rx, '4chan15Rx')
    assert len(helper) == 489
    assert read(peer_site+13, 4) == bytes.fromhex('4983ff04')
    for tag, count in [(3, 1), (4, 2)]:
        assert helper.count(bytes.fromhex('49c7842410010000') + struct.pack('<I', tag)) == count
    print('peer', hex(peer_site), 'Rx::recv', hex(rx), sha(helper), 'tag3 x1 tag4 x2')
    vt, = [s for s, dest in rel.items() if dest == clone]
    assert rip(clone) == vt and len(body(clone, 'noop_clone')) == 10
    noop = rel[vt+8]
    assert rel[vt+16] == rel[vt+24] == noop and body(noop, 'noop') == b'\xc3'
    jt = table(a)
    expected = {14: vt, 60: jt, 93: rx,
                172: panic_slot(0x1681e80, b'`async fn` resumed after panicking'),
                187: panic_slot(0x1681e60, b'`async fn` resumed after completion')}
    target = body(a, 'now_or_never')
    row, = [r for r in linked if r['start'] == a]
    obj = original[row['index']]
    assert obj['bin_name'] == 'thinlto_sv2' and obj['start'] == a and 'now_or_never' in obj['symbol']
    src = code[row['source_offset']:row['source_offset']+224]
    before = unlinked[obj['source_offset']:obj['source_offset']+224]
    assert len(target) == len(src) == len(before) == 224
    assert sha(before) == obj['source_body_sha256'] == row['unlinked_sha256']
    assert sha(src) == row['source_body_sha256'] and sha(target) == row['target_body_sha256']
    assert row['placed'] == [135, 214, 220]
    fields = {r['offset']: r['kind'] for r in obj['relocations']}
    assert fields == {14:2, 60:2, 93:4, 135:9, 166:2, 172:9, 181:2, 187:9, 214:4, 220:9}
    assert all(r['width'] == 4 and r['addend'] == -4 for r in obj['relocations'])
    assert all(before[o:o+4] == bytes(4) for o in fields)
    assert all(x == y or any(o <= i < o+4 for o in row['placed'])
               for i, (x, y) in enumerate(zip(src, before)))
    diffs = [i for i, (x, y) in enumerate(zip(src, target)) if x != y]
    assert 224-len(diffs) == row['after'] == catalogue[a]['raw_equal_bytes']
    assert set(r['offset'] for r in row['relocations']) == set(expected) | {166, 181}
    assert all(any(o <= i < o+4 for o in (*expected, 166, 181)) for i in diffs)
    print('wave4', sha(before), 'linked', sha(src), 'target', sha(target))
    print('linked hex', src.hex())
    print('diff decimal', diffs)
    print('ELF offsets:types addend=-4', fields)
    print('predicted', ' '.join(f'{o}={v:#x}' for o, v in expected.items()))
    check_fields(target, a, expected)
    assert target[0x35:0x39] == bytes.fromhex('0fb64610')
    assert target[0x49:0x52] == bytes.fromhex('488b36eb04488b7608')
    assert target[0x61:0x6b] == bytes.fromhex('83bc244001000004750d')
    assert target[0x6b:0x76] == bytes.fromhex('48c7831001000004000000')
    assert target[0x7d:0x82] == bytes.fromhex('ba20010000')
    assert target.count(bytes.fromhex('ff5018')) == 2
    location = rip(a+0xa3)
    assert location == rip(a+0xb2)
    path = b'z_vendor/tokio/src/sync/mpsc/unbounded.rs'
    path_va = raw.index(b'/home/ubuntu/hl/code_Mainnet/' + path)
    matches = [s for s, v in rel.items() if v == path_va
               and read(s+8, 16) == struct.pack('<QII', 70, 167, 47)]
    line = (V / 'tokio-1.53.1/src/sync/mpsc/unbounded.rs').read_text().splitlines()[166]
    assert 'async fn recv(' in line and line[46] == '{'
    assert location in matches and len(matches) == 7
    residual = [i for i in diffs if not any(o <= i < o+4 for o in expected)]
    print('observed location', hex(location), 'among', len(matches), 'unplaced diff', residual)
    for off in expected:
        broken = bytearray(target)
        broken[off] ^= 1
        try:
            check_fields(broken, a, expected)
        except ValueError as exc:
            assert exc.args == (off,)
        else:
            raise AssertionError('corruption passed')
    print('rejected 5 individual rel32 corruptions')
    return target, rx


first, rx1 = compare(0x14ddb10, 0x14cfa80, 0x15aff60, 0x15b5c00, 0x15b5c20)
second, rx2 = compare(0x16d05d0, 0x16cae70, 0x16d3c40, 0x16b3b40, 0x16b3b60)

for data, addr, other in [(first, 0x15b5c20, rx2), (second, 0x16b3b60, rx1)]:
    try:
        check_fields(data, addr, {93: other})
    except ValueError as exc:
        assert exc.args == (93,)
    else:
        raise AssertionError('wrong Rx copy accepted')
print('rejected both cross-copy Rx placements')
