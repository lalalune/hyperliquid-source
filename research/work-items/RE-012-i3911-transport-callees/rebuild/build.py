#!/usr/bin/env python3
"""Compile the harnesses of the transport packets and keep their objects.

  build.py WORK NAME...   compile each named harness (offline, rustc 1.95.0) and write WORK/objs/NAME.pkl.xz
  build.py --list         names of all harnesses

First a native build, as the packet of the harness does it (Linux target, objects by -Csave-temps); if that gives no ELF object, a
second one with cross/ in front of PATH: same sources and options, no C compiler, a link step that only keeps the objects.
Scratch goes to $CARGO_TARGET_DIR. Nothing built here is run. bindings.py of RE-012-i3911-transport-compiled-operands knows most
harnesses; makers() adds later packets and the two crates of this packet.
"""
import lzma
import os
from pathlib import Path
import pickle
import re
import shutil
import subprocess
import sys
import time

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ITEMS = HERE.parents[1]
OPERANDS = ITEMS / 'RE-012-i3911-transport-compiled-operands'
T = 'RE-006-node115-transport-4of4-dec24-'
# sha256 of the crates serde_json 1.0.154 and 1.0.152, as Cargo.lock names them
SERDE_JSON = ('e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6',
              '1741ab7a6cc54a03a89b5d563ed60075c277d9e3cfa73ad0c1f23f23974703c6')


def makers(own):
    """Harnesses that bindings.py does not list. own is harnesses.py of that packet, whose helpers are used."""
    def step(packet, function):
        def build(out, env):
            made = getattr(own.load(T + packet), function)(out, env)
            return made if isinstance(made, (list, tuple)) else [made]
        return own.elves(build)

    def content(name):
        def build(out, env):
            own.load(T + 'operand-content').compile_harness(name, out, out.parent / 'home')
            return [out]
        return own.elves(build)

    def lines(packet, *words):  # the report line writers: a cargo build whose messages feed the second script
        def build(out, env):
            base = dict(os.environ, CARGO_TARGET_DIR=str(out / 't'), RUSTFLAGS='-Csave-temps')
            # The lock of the packet is older than the change of net-utils to serde_json 1.0.152.
            source, copy = ITEMS / packet, out / 'crate'
            copy.mkdir()
            text = (source / 'Cargo.toml').read_text(encoding="utf-8").replace('"=1.0.154"', '"=1.0.152"')
            text = re.sub(r'path = "([^"]+)"', lambda m: f'path = "{(source / m[1]).resolve()}"', text)
            (copy / 'Cargo.toml').write_text(text, encoding="utf-8")
            lock = (source / 'Cargo.lock').read_text(encoding="utf-8").replace('"1.0.154"', '"1.0.152"')
            (copy / 'Cargo.lock').write_text(lock.replace(*SERDE_JSON), encoding="utf-8")
            said = subprocess.run(['cargo', '+1.95.0', 'build', '--manifest-path', str(copy / 'Cargo.toml'), '--offline', '--release',
                                   '--locked', '--message-format=json', '-j4', *words], env=base, stdout=subprocess.PIPE, check=True).stdout
            (out / 'm.json').write_bytes(said.replace(b'/x86_64-unknown-linux-gnu/release/', b'/release/'))
            # daily_liner.rs refers to three more modules of node115-base than the packet's stream.rs passes on.
            for name in ('build.py', 'line.rs', 'stream.rs'):
                text = (ITEMS / 'RE-012-node115-report-lines' / name).read_text(encoding="utf-8").replace('"../../../src/', f'"{ITEMS.parents[1]}/src/')
                text = text.replace('HERE.parents[2]', f'Path({str(ITEMS.parents[1])!r})')
                (copy / name).write_text(text.replace('source_base::{', 'source_base::{latency_ema_projection, limited_display, time_producer, '), encoding="utf-8")
            subprocess.run(['python3', '-B', str(copy / 'build.py'), str(out / 't'), str(out / 'm.json'),
                            str(out / 'probe')], check=True)
            return [out / 'probe']
        return own.elves(build)

    def delay(out, env):
        root = out / 'root'
        (root / 'work').mkdir(parents=True)
        for name in ('research', 'src'):
            (root / name).symlink_to(ITEMS.parents[1] / name)
        subprocess.run(['python3', '-B', str(HERE / 'delay.py'), str(root)], check=True)
        return [p for p in (root / 'work').rglob('split-unified-a') if p.is_dir()]

    cargo, flags = own.packet_cargo, f'-Csave-temps -Awarnings --remap-path-prefix={(ITEMS.parents[1] / "src").resolve()}=src'
    found = {
        'fix-delay': own.elves(delay),
        'fix-result-debug': own.crate(str(HERE.parent / 'result-debug'), flags),
        'fix-minute': own.crate(str(HERE.parent / 'minute-counter'), flags),
        'line-total': lines('RE-012-node115-report-endpoints'),
        'line-rows': lines('RE-012-node115-report-json', '--features', 'raw-value'),
        'response-decode': cargo('RE-012-node115-transport-response-decode'),
        'limited-1': cargo('RE-012-node115-transport-limited-decode'),
        'dbg-w2': cargo('RE-001-node115-first-party-debug-wave2-census/harness')}
    for name, packet, function in (
            ('channels', 'channel-constructors', 'channels'), ('sampler', 'codec-sampler', 'program'), ('getters', 'endpoint-getters', 'program'),
            ('capture', 'forward-capture', 'program'), ('greeting', 'greeting-decoder', 'greeting'), ('lock-scopes', 'lock-scopes', 'scopes'),
            ('lz4', 'lz4-release', 'polls'), ('peer', 'peer-ip-serializer', 'peer'), ('buckets', 'rate-buckets-call-once', 'buckets')):
        found['x-' + name] = step(packet, function)
    for name in 'report-writers json-readers file-readers'.split():
        found[name] = content(name)
    for name in 's1568 s1750 s2245'.split():
        found['limited-' + name] = cargo('RE-012-i3911-transport-limited-decode-wave2', '--features', name)
    for name in 'evm-kvs greeting request'.split():
        found['msg-' + name] = cargo('RE-012-node115-transport-message-encode', '--bin', name)
    return found


def elf(paths):
    """The distinct Linux objects among the files, without the ones that rustc keeps from before optimisation."""
    kept, seen = [], set()
    for path in paths:
        data = path.read_bytes() if path.is_file() and 'no-opt' not in path.name else b''
        if data[:6] == b'\x7fELF\x02\x01' and data[16:20] == b'\1\0\x3e\0' and data not in seen:
            seen.add(data)
            kept.append((path.name, data))
    return kept


def one(name, make, work, bindings, bind, cross):
    scratch, path = Path(os.environ['CARGO_TARGET_DIR']) / f'{name}-b', os.environ['PATH']
    shutil.rmtree(scratch, ignore_errors=True)
    for folder in ('home', 'out', 'objout'):
        (scratch / folder).mkdir(parents=True)
    modules, began, error = set(sys.modules), time.time(), ''
    if cross:
        rustc = subprocess.run(['rustup', 'which', '--toolchain', '1.95.0', 'rustc'], capture_output=True, text=True, check=True).stdout
        os.environ.update(PATH=f'{HERE}/cross:{path}', OBJOUT=str(scratch / 'objout'), CROSS_TOOLCHAIN=os.path.dirname(rustc.strip()),
                          BASH_ENV=f'{HERE}/cross/env.sh')
    try:
        folders = []
        try:
            folders = make(scratch / 'out', bind.data.closure.environment(scratch / 'home'))
        except Exception as e:  # a packet script may stop at its link step; the objects are there by then
            error = f'{type(e).__name__}: {str(e)[-400:]}'
        found = {p for f in folders for p in Path(f).rglob('*.o')} | set((scratch / 'objout').rglob('*.o') if cross else ())
        objects = elf(sorted(found))
        if objects:
            (work / 'objs' / f'{name}.pkl.xz').write_bytes(lzma.compress(pickle.dumps(objects), preset=1))
        print(name, 'cross' if cross else 'native', len(objects), 'objects', round(time.time() - began), 's', '' if objects else error, flush=True)
        return bool(objects)
    finally:
        os.environ['PATH'] = path
        for key in ('OBJOUT', 'CROSS_TOOLCHAIN', 'BASH_ENV'):
            os.environ.pop(key, None)
        shutil.rmtree(scratch, ignore_errors=True)
        bindings.forget(modules)


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    sys.path.insert(0, str(OPERANDS))
    import bindings
    os.environ['CARGO_NET_OFFLINE'] = 'true'
    known = bindings.known()
    known.update(makers(bindings.load(OPERANDS / 'harnesses.py', 'own_harnesses')))
    if sys.argv[1] == '--list':
        return print('\n'.join(known))
    bind, work = bindings.load(OPERANDS / 'bind.py', 'bind'), Path(sys.argv[1]).resolve()
    (work / 'objs').mkdir(parents=True, exist_ok=True)
    left = [n for n in sys.argv[2:] if not (work / 'objs' / f'{n}.pkl.xz').exists()]
    failed = [n for n in left if not any(one(n, known[n], work, bindings, bind, cross) for cross in (False, True))]
    print(len(left) - len(failed), 'compiled, failed:', ' '.join(failed) or 'none')


if __name__ == '__main__':
    main()
