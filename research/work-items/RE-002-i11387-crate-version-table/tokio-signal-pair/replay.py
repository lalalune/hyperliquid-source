"""Static Tokio signal initializer and Mio pair comparison, RE-002 #11387."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib

assert __debug__
spec = importlib.util.spec_from_file_location(
    'tcp', Path(__file__).resolve().parents[1]/'mio-tcp-imports/replay.py')
tcp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tcp)
root = Path('src/hl-node').resolve()
archive = Path(sys.argv[1])
checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
assert checksum == 'a9e9e0b4211b72e7b8b6e85c807d36c212bdb33ea8587f7569562a84df5465b1'
print('signal-hook-registry 1.4.2', checksum)


def build(tmp):
    with tarfile.open(archive) as tar:
        tar.extractall(tmp, filter='data')
    d = tmp/'workspace'
    d.mkdir()
    for name in ['src', 'tests', 'vendor', 'build.rs']:
        if (root/name).exists():
            (d/name).symlink_to(root/name)
    manifest = (root/'Cargo.toml').read_text(encoding="utf-8").replace('"../', '"'+str(root.parent)+'/')
    pin = '["rt", "rt-multi-thread", "time"]'
    assert manifest.count(pin) == 1
    manifest = manifest.replace(pin, pin[:-1]+', "signal"]')
    (d/'Cargo.toml').write_text(manifest+'\nsignal-hook-registry = {path="../signal-hook-registry-1.4.2"}\n', encoding="utf-8")
    lock = d/'Cargo.lock'
    lock.write_bytes((root/'Cargo.lock').read_bytes())
    packages = tomllib.loads(lock.read_text(encoding="utf-8"))['package']
    tokio, = [p for p in packages if p['name'] == 'tokio']
    assert tokio['version'] == '1.53.1' and 'signal-hook-registry' not in tokio['dependencies']
    assert '1.2.5' in [p['version'] for p in packages if p['name'] == 'mio']
    subprocess.run(['cargo', 'metadata', '--offline', '--format-version=1'], cwd=d,
                   stdout=subprocess.DEVNULL, check=True)
    tokio['dependencies'] = sorted(tokio['dependencies']+['signal-hook-registry'])
    packages.append(dict(name='signal-hook-registry', version='1.4.2', dependencies=['libc']))
    assert sorted(packages, key=lambda p:p['name']) == tomllib.loads(lock.read_text(encoding="utf-8"))['package']
    print('only package delta +signal-hook-registry 1.4.2 from tokio', hashlib.sha256(lock.read_bytes()).hexdigest())
    subprocess.run(['cargo', 'build', '--locked', '--offline', '--release', '-p', 'tokio', '--lib', '-j2'],
                   cwd=d, env=dict(os.environ, CARGO_PROFILE_RELEASE_LTO='thin'), check=True)
    deps = d/'target/release/deps'
    for name in ['tokio', 'mio']:
        fp, = (deps.parent/'.fingerprint').glob(name+'-*/lib-'+name+'.json')
        print(name, json.loads(fp.read_text(encoding="utf-8"))['features'])
    lib, = deps.glob('libtokio-*.rlib')
    subprocess.run(['rustc', '--edition=2021', '-O', '-Coverflow-checks=yes', '-Clto=thin',
                    '-Csave-temps', '-Ccodegen-units=16', '-L', f'dependency={deps}',
                    '--extern', f'tokio={lib}', '--crate-name', 'probe', '-'], cwd=tmp, check=True,
                   input=b'fn main(){let _ = std::hint::black_box(tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()));}')


def compare(tmp):
    symbols = {}
    for obj in sorted(tmp.glob('probe.*.o')):
        if not obj.name.startswith(('probe.tokio-', 'probe.mio-')):
            continue
        for line in tcp.run('nm', '-S', obj).splitlines():
            w = line.split()
            if len(w) == 4 and w[2] in ('T', 'D', 'R'):
                symbols[w[3]] = (obj, int(w[1], 16))
    init, = [s for s in symbols if 'registry12globals_init17h' in s]
    obj, size = symbols[init]
    assert size == 200
    sec = '.text.'+init
    block = tcp.run('objdump', '-r', obj).split('RELOCATION RECORDS FOR ['+sec+']:\n')[1]
    refs = {int(w[0], 16): w[2].split('-')[0] for line in block.split('\n\n')[0].splitlines()[1:]
            if (w := line.split())}
    child = refs[19]
    assert 'mio3sys4unix3uds4pair17h' in child
    assert '9from_iter17h' in refs[50] and 'drop_in_place' in refs[182]
    for offset, va in [(19, 0x475b160), (50, 0x5ce1320), (182, 0x5cdd280)]:
        name = refs[offset]
        print(name, 'object vs target', symbols[name][1], len(tcp.frame(va)[2]))
    assert symbols[child][1] == 175
    for slot, dest in [(0x64df6a0, 0x1680c30), (0x64df4c0, 0x1680cab),
                       (0x64c5520, 0x5cdd280), (0x64c5538, 0x5ca5610), (0x64c5700, 0x449562), (0x64df770, 0x1680bd0)]:
        line, = [s for s in tcp.rel if s.startswith(f'{slot:016x} ') and
                 'R_X86_64_RELATIVE' in s and s.endswith(f' {dest:x}')]
        print(line)
    assert tcp.image[0x94c787:0x94c787+27] == b'failed to create UnixStream'
    assert tcp.image[0x449562:0x449562+62].endswith(b'/tokio/src/signal/unix.rs')
    assert struct.unpack_from('<QQII', tcp.image, 0x64c3700) == (0, 62, 71, 53)
    loc_obj = symbols[refs[110]][0]
    loc = tcp.section(loc_obj, '.data.rel.ro.'+refs[110])
    print('source Location', loc.hex(), 'target', tcp.image[0x64c3700:0x64c3718].hex())
    assert struct.unpack_from('<II', loc, 16) == (71, 53)
    message = tcp.section(symbols[refs[96]][0], '.rodata.'+refs[96])
    assert message == tcp.image[0x94c787:0x94c787+27]
    vt_obj = symbols[refs[103]][0]
    vt = '.data.rel.ro.'+refs[103]
    data = tcp.section(vt_obj, vt)
    assert data == tcp.image[0x64c3520:0x64c3540] and len(data) == 32
    records = tcp.run('objdump', '-r', vt_obj).split('RELOCATION RECORDS FOR ['+vt+']:\n')[1]
    first, second = records.split('\n\n')[0].splitlines()[1:]
    assert first.split() == ['0000000000000000', 'R_X86_64_64', refs[182]]
    assert second.split()[:2] == ['0000000000000018', 'R_X86_64_64'] and '5Debug3fmt' in second
    print('vtable', data.hex(), first, second)

    def resolve(kind, name):
        for key, va in [('13unwrap_failed', 0x64df6a0), ('16panic_in_cleanup', 0x64df4c0),
                        ('13expect_failed', 0x64df770)]:
            if name.endswith(key):
                assert kind == 'R_X86_64_GOTPCREL'
                return va
        if kind == 'R_X86_64_PC32':
            return {refs[96]: 0x94c787, refs[103]: 0x64c5520, refs[110]: 0x64c5700}[name]
        if kind == 'R_X86_64_PLT32' and name != '_Unwind_Resume':
            return {child: 0x475b160, refs[50]: 0x5ce1320, refs[182]: 0x5cdd280}[name]
        return tcp.resolve(kind, name)

    p, start, body = tcp.frame(0x5cfcec0)
    assert start == 0x5cfcec0 and tcp.image[p+16] == 4
    assert p+17+struct.unpack_from('<i', tcp.image, p+17)[0] == 0x405394
    table = tcp.section(obj, sec.replace('.text.', '.gcc_except_table.'))
    print('init LSDA', table.hex(), tcp.image[0x405394:0x405394+44].hex())
    assert len(table) == 44 and table == tcp.image[0x405394:0x405394+44]
    tcp.caller(0x5cfced2, 0x475b160)
    tcp.check(obj, sec, start, 12, resolve)
    child_obj = symbols[child][0]
    child_sec = '.text.'+child
    fields = tcp.run('objdump', '-r', child_obj).split('RELOCATION RECORDS FOR ['+child_sec+']:\n')[1]
    data = [s.split()[2].split('-')[0] for s in fields.split('\n\n')[0].splitlines() if 'R_X86_64_PC32' in s]
    assert data == data[:2]*2 and len(data) == 4

    def child_resolve(kind, name):
        if kind == 'R_X86_64_PC32':
            return {data[0]: 0x458e10, data[1]: 0x6496020}[name]
        return resolve(kind, name)

    tcp.check(child_obj, child_sec, 0x475b160, 10, child_resolve, 0x34d5fc)
    assert body[19:23] != struct.pack('<i', 0x475b050-start-23)
    print('rejected alternate Mio TCP accept edge')


with tempfile.TemporaryDirectory(dir='work') as folder:
    tmp = Path(folder).resolve()
    build(tmp)
    compare(tmp)
