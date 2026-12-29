"""SignalInfo's watch edges and globals_init's error cleanup, RE-002 i11387."""
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'jem', Path(__file__).resolve().parents[1]/'tokio-signal-jemalloc/replay.py')
jem = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jem)
tcp = jem.tcp


def linked(syms, chain):
    probe = next(iter(syms.values()))[0].parent/'probe'
    names = {w[3]: (int(w[0], 16), int(w[1], 16)) for line in tcp.run('nm', '-S', probe).splitlines()
             if len(w := line.split()) == 4 and w[2] in ('t', 'T')}
    got = {int(w[0], 16): int(w[3], 16) for line in tcp.run('readelf', '-Wr', probe).splitlines()
           if len(w := line.split()) == 4 and w[2] == 'R_X86_64_RELATIVE'}
    hdr, = [w for line in tcp.run('objdump', '-h', probe).splitlines()
            if len(w := line.split()) >= 6 and w[1] == '.text']
    delta = int(hdr[3], 16)-int(hdr[5], 16)
    image = probe.read_bytes()
    for name, fields in chain:
        start, size = names[name]
        assert size == syms[name][1]
        body = image[start-delta:start-delta+size]
        print('linked', name, hex(start), size, body.hex())
        for k, child in fields.items():
            dest = start+k+4+int.from_bytes(body[k:k+4], 'little', signed=True)
            if body[k-1] != 0xe8:
                assert body[k-2:k] in (b'\xff\x15', b'\xff\x25')
                dest = got[dest]
            assert names[child][0] == dest
            print('linked edge', hex(start), k, hex(dest), child)


def check(base, syms):
    err = jem.child(syms, 182)
    old = jem.child(base, 182)
    assert base[old][1] == 141 and 'io..error..Error' in err
    print('system error', tcp.section(base[old][0], '.text.'+old).hex())
    tcp.caller(0x5cfcf75, 0x5cdd280)
    vec = jem.refs(syms, jem.child(syms, 50))[121]
    item = jem.refs(syms, vec)[46]
    calls = jem.refs(syms, item)
    notify, arc = calls[35], calls[53]
    assert 'BigNotify14notify_waiters' in notify and '9drop_slow' in arc == calls[127]
    tcp.caller(0x5cfc911, 0x5cfcc50, 0x64ecba8)
    tcp.caller(0x5cfc923, 0x5ce8860, 0x64ecc58)
    tcp.caller(0x5cfc96d, 0x5ce8860, 0x64ecc58)
    targets = jem.refs(syms, notify)
    guard, lock = targets[56], targets[481]
    assert 'NotifyGuard14notify_waiters' in guard and 'RawMutex9lock_slow' in lock
    assert list(targets.values()) == [guard]*8 + [lock]*8
    tcp.caller(0x5cfcc86, 0x5ce57c0, 0x64e01e8)
    tcp.caller(0x5cfce2f, 0x5bb59d0, 0x64e01f8)
    init, = [s for s in syms if "registry12globals_init17h" in s]
    box = jem.child(syms, 50)
    linked(syms, [(init, {50: box, 182: err}), (box, {121: vec}), (vec, {46: item, 126: item}),
                  (item, {35: notify, 53: arc, 127: arc}), (notify, targets), (arc, {}), (err, {})])
    print('guard candidate vs target', syms[guard][1], len(tcp.frame(0x5ce57c0)[2]))

    def resolve(kind, name):
        if name == '_Unwind_Resume':
            return tcp.resolve(kind, name)
        assert kind == 'R_X86_64_GOTPCREL'
        return {'_rjem_sdallocx': 0x64df4a0, guard: 0x64e01e8, lock: 0x64e01f8}[name]

    for name, va, n in [(err, 0x5cdd280, 5), (arc, 0x5ce8860, 1), (notify, 0x5cfcc50, 16)]:
        tcp.check(syms[name][0], '.text.'+name, va, n, resolve)
    jem.lsda(syms, err, 0x5cdd280, 0x40278c)
    swapped = 0x64e01f8 - (0x5cfcc50+56+4)
    assert tcp.image[0x5cfbc88:0x5cfbc8c] != swapped.to_bytes(4, 'little', signed=True)
    print('rejected lock slot at guard call')



def run():
    # At d37a5e04 the integrated lock omits one unrelated path edge.
    # Keep the original lock intact and accept only that exact metadata delta.
    import tempfile
    import tomllib
    import subprocess
    import hashlib

    root = jem.scope['root']
    with tempfile.TemporaryDirectory(dir='work') as folder:
        copy = Path(folder).resolve()
        for name in ['src', 'tests', 'vendor', 'build.rs']:
            if (root/name).exists():
                (copy/name).symlink_to(root/name)
        manifest = (root/'Cargo.toml').read_text(encoding="utf-8").replace('"../', '"'+str(root.parent)+'/')
        (copy/'Cargo.toml').write_text(manifest, encoding="utf-8")
        lock = copy/'Cargo.lock'
        lock.write_bytes((root/'Cargo.lock').read_bytes())
        expected = tomllib.loads(lock.read_text(encoding="utf-8"))
        subprocess.run(['cargo', 'metadata', '--offline', '--format-version=1'],
                       cwd=copy, stdout=subprocess.DEVNULL, check=True)
        actual = tomllib.loads(lock.read_text(encoding="utf-8"))
        if expected != actual:
            delay, = [p for p in expected['package'] if p['name'] == 'node115-restart-delay']
            assert 'dependencies' not in delay
            delay['dependencies'] = ['node115-restart-threshold']
            assert expected == actual
            print('temporary lock +restart-delay -> restart-threshold')
        print('metadata lock', hashlib.sha256(lock.read_bytes()).hexdigest())
        jem.scope['root'] = copy
        jem.run(check)


if __name__ == '__main__':
    run()
