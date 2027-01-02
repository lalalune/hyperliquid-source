"""RE-002 i11387. Repeat the same Tokio link with a different global allocator."""
import ast
import hashlib
import json
from pathlib import Path
import subprocess
import struct
import tempfile

assert __debug__
family = Path(__file__).resolve().parents[1]
prior = family/'tokio-signal-pair/replay.py'
# The previous packet has an unconditional temporary-directory driver.
# Load its definitions without running that driver or changing the packet.
tree = ast.parse(prior.read_text())
assert isinstance(tree.body.pop(), ast.With)
scope = {'__file__': str(prior)}
exec(compile(tree, str(prior), 'exec'), scope)
tcp = scope['tcp']
risk = Path('src/node115-risk-spot-keyed-refresh')


def allocator(out):
    subprocess.run(['cargo', 'build', '--locked', '--offline', '--release',
                    '--manifest-path', risk/'Cargo.toml', '-p', 'tikv-jemallocator',
                    '--lib', '-j2', '--target-dir', out], check=True)
    for name in ['tikv-jemallocator', 'tikv-jemalloc-sys']:
        fp, = sorted((out/'release/.fingerprint').glob(name+'-*/lib-'+name.replace('-', '_')+'.json'))
        print(name, json.loads(fp.read_text())['features'])
    return out/'release/deps'


def link(tmp, dest, jem):
    deps = tmp/'workspace/target/release/deps'
    lib, = sorted(deps.glob('libtokio-*.rlib'))
    alloc, = sorted(jem.glob('libtikv_jemallocator-*.rlib'))
    subprocess.run(['rustc', '--edition=2021', '-O', '-Coverflow-checks=yes', '-Clto=thin',
                    '-Csave-temps', '-Ccodegen-units=16', '-L', f'dependency={deps}',
                    '-L', f'dependency={jem}', '--extern', f'tokio={lib}', '--extern',
                    f'tikv_jemallocator={alloc}', '--crate-name', 'probe', '-'],
                   cwd=dest, check=True, input=b"""
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main(){let _ = std::hint::black_box(tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()));}
""")


def symbols(folder):
    return {w[3]: (obj, int(w[1], 16)) for obj in sorted(folder.glob('probe.tokio-*.o'))
            for line in tcp.run('nm', '-S', obj).splitlines()
            if len(w := line.split()) == 4 and w[2] in ('T', 'D', 'R')}


def refs(syms, name):
    block = tcp.run('objdump', '-r', syms[name][0]).split(
        'RELOCATION RECORDS FOR [.text.'+name+']:\n')[1].split('\n\n')[0]
    return {int(w[0], 16): w[2].split('-')[0] for line in block.splitlines()[1:] if (w := line.split())}


def child(syms, offset):
    init, = [s for s in syms if 'registry12globals_init17h' in s]
    name = refs(syms, init)[offset]
    print('initializer', offset, name, syms[name][1])
    return name


def slots():
    data = json.loads((family.parent/'RE-002-node115-jemalloc-source-link/linked-comparison.json').read_text())
    assert data['target_sha256'] == tcp.digest
    for slot, va, name in [(0x64df588, 0x635a7a0, '_rjem_realloc'), (0x64df4a0, 0x635de30, '_rjem_sdallocx'),
                           (0x64df498, 0x141e264, None), (0x64df4c0, 0x1680cab, None),
                           (0x64ecba8, 0x5cfcc50, None), (0x64ecc58, 0x5ce8860, None),
                           (0x64df6b8, 0x1680e80, None), (0x64c6fd8, 0x442e47, None)]:
        line, = [r for r in tcp.rel if r.startswith(f'{slot:016x} ') and
                 'R_X86_64_RELATIVE' in r and r.endswith(f' {va:x}')]
        print(line)
        if name:
            row, = [r for r in data['records'] if r['start'] == va]
            assert row['builds'][0]['symbol'] == name
            _, start, body = tcp.frame(va)
            assert start == va and hashlib.sha256(body).hexdigest() == row['sha256']
            print(name, row['id'], row['sha256'])


def lsda(syms, name, va, table):
    p, _, _ = tcp.frame(va)
    assert tcp.image[p+16] == 4 and p+17+struct.unpack_from('<i', tcp.image, p+17)[0] == table
    obj = syms[name][0]
    sec = '.gcc_except_table.'+name
    data = tcp.section(obj, sec)
    assert 'RELOCATION RECORDS FOR ['+sec+']:' not in tcp.run('objdump', '-r', obj)
    actual = tcp.image[table:table+len(data)]
    print('exception', hex(table), len(data), data.hex(), actual.hex())
    assert data == actual and data[4] ^ 1 != actual[4]


def compare(base, syms):
    slots()
    tcp.caller(0x5cfcef1, 0x5ce1320)
    old = child(base, 50)
    assert base[old][1] == 130 and {'free', 'realloc'} <= set(refs(base, old).values())
    print('system', tcp.section(base[old][0], '.text.'+old).hex())
    box = child(syms, 50)
    collect, vec = (refs(syms, box)[k] for k in (14, 121))
    item = refs(syms, vec)[46]
    assert 'boxed4iter' in box and 'spec_from_iter' in collect
    assert 'Vec$LT$tokio..signal..unix..SignalInfo' in vec and 'place$LT$tokio..signal..unix..SignalInfo' in item
    print('collection child', syms[collect][1], len(tcp.frame(0x5cfe910)[2]))
    msg, loc = (refs(syms, item)[k] for k in (83, 90))
    message = tcp.section(syms[msg][0], '.rodata.'+msg)
    location = tcp.section(syms[loc][0], '.data.rel.ro.'+loc)
    print('panic data', message.hex(), location.hex(), tcp.image[0x64c4fd8:0x64c4ff0].hex())
    assert message == tcp.image[0x94dc90:0x94dc90+len(message)]
    assert location[16:] == tcp.image[0x64c4fe8:0x64c4ff0]
    direct = {collect: 0x5cfe910, vec: 0x5cfc9c0, item: 0x5cfc8f0}

    def resolve(kind, name):
        if kind == 'R_X86_64_PLT32':
            return tcp.resolve(kind, name) if name == '_Unwind_Resume' else direct[name]
        if kind == 'R_X86_64_PC32':
            return {msg: 0x94dc90, loc: 0x64c6fd8}[name]
        assert kind == 'R_X86_64_GOTPCREL'
        va, = [addr for key, addr in [('_rjem_sdallocx', 0x64df4a0), ('_rjem_realloc', 0x64df588),
               ('12handle_error', 0x64df498), ('16panic_in_cleanup', 0x64df4c0),
               ('14notify_waiters', 0x64ecba8), ('9drop_slow', 0x64ecc58), ('9panic_fmt', 0x64df6b8)] if key in name]
        return va

    for name, va, n, table in [(box, 0x5ce1320, 7, 0x402bf4), (vec, 0x5cfc9c0, 6, 0x4052c0),
                               (item, 0x5cfc8f0, 12, 0x405298)]:
        tcp.check(syms[name][0], '.text.'+name, va, n, resolve)
        lsda(syms, name, va, table)


def run(extra=None):
    with tempfile.TemporaryDirectory(dir='work') as folder:
        tmp = Path(folder).resolve()
        for path in [prior, risk/'Cargo.lock', Path('src/hl-node/Cargo.lock')]:
            print(path.name, hashlib.sha256(path.read_bytes()).hexdigest())
        jem = allocator(tmp/'allocator')
        scope['build'](tmp)
        scope['compare'](tmp)
        dest = tmp/'jem'
        dest.mkdir()
        link(tmp, dest, jem)
        scope['compare'](dest)
        base, candidate = symbols(tmp), symbols(dest)
        compare(base, candidate)
        if extra:
            extra(base, candidate)


if __name__ == '__main__':
    run()
