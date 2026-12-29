#!/usr/bin/env python3
"""Replay the builds of packets without network and with an empty CARGO_HOME; keep the open unwind records they give.

  replay.py LIST OUT_DIR [--lanes N] [--limit S]     LIST: one packet (RE-...) or src/CRATE per line

Per packet, in a throwaway overlay of the checkout: the build commands of its README and build.sh, every crate whose lock
file names no registry, and every top-level .rs file as a program or library. The w3 shim keeps each object.
"""
import sys
sys.dont_write_bytecode = True
import argparse, hashlib, json, os, re, shutil, subprocess, time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import harvest as H
ROOT = H.ROOT
W3 = ROOT / 'research/work-items/RE-002-i11364-unwind-sweep-w3'
text = (W3 / 'sweep.py').read_text(encoding="utf-8")
ns = {'re': re, 'HERE': W3}
exec(text[text.index('SKIP = '):text.index('def crate(')], ns)
TRIPLE = 'x86_64-unknown-linux-gnu'

def script(name):
    """(folder, shell text)"""
    if name.startswith('src/'):
        folder, lines = ROOT / name, ''
    else:
        folder = W3.parent / name
        lines = ns['commands'](name) if (folder / 'README.md').is_file() else ''
    rel = folder.relative_to(ROOT)
    out = ['set +e', lines]
    for lock in sorted(folder.rglob('Cargo.lock'))[:12]:
        d = lock.parent
        if 'vendor' in d.parts or not (d / 'Cargo.toml').is_file() : continue
        out.append(f'cargo +1.95.0 build --release --offline --locked --target {TRIPLE} --manifest-path {d.relative_to(ROOT)}/Cargo.toml --target-dir work/tmp/t')
    for rs in sorted(folder.glob('*.rs'))[:12]:
        t = rs.read_text(errors='replace', encoding="utf-8")
        prog = re.search(r'^\s*(?:pub )?fn main\s*\(', t, re.M) or '#![no_main]' in t
        for units in (1, 16):
            kind = '--crate-type=bin -Clto=thin -Clinker=/usr/bin/true' if prog else '--crate-type=lib --emit=obj'
            out.append(f'mkdir -p work/tmp/{rs.stem}.{units}; rustc +1.95.0 --edition=2021 --crate-name probe --target {TRIPLE} -Copt-level=3 '
                       f'-Coverflow-checks=yes -Ccodegen-units={units} {kind} --out-dir work/tmp/{rs.stem}.{units} {rel}/{rs.name}')
    return '\n'.join(out) + '\n'

def replay(job):
    name, base, limit = job
    slug = name.replace('/', '_'); out = Path(base) / slug
    if out.with_suffix('.json').exists(): return name, None
    wipe = lambda p: subprocess.run(['unshare', '-r', 'rm', '-rf', str(p)])
    wipe(out)
    caps, over = out / 'objects', out / 'overlay'
    for p in (caps, out / 'bin', *(over / d for d in ('upper', 'work', 'root', 'home', 'tmp'))): p.mkdir(parents=True)
    (out / 'commands.sh').write_text(script(name), encoding="utf-8")
    shutil.copy(W3 / 'rustc_shim.py', out / 'bin/rustc'); (out / 'bin/rustc').chmod(0o755)
    shutil.copy(Path(__file__).with_name('cargo_shim.py'), out / 'bin/cargo'); (out / 'bin/cargo').chmod(0o755)
    env = dict(os.environ, REAL_CARGO=shutil.which('cargo'), VENDORED=str(Path(base) / 'vendored.json'), OVERLAY_ROOT=str(over / 'root'), CAPDIR=str(caps), REAL_RUSTC=shutil.which('rustc'), RUSTC_WRAPPER=str(out / 'bin/rustc'), CARGO_HOME=str(over / 'home'),
               PATH=f"{out / 'bin'}:{os.environ['PATH']}", CARGO_BUILD_JOBS='2', PYTHONDONTWRITEBYTECODE='1', CARGO_NET_OFFLINE='true',
               CARGO_INCREMENTAL='0')
    inner = f'''set -e
mount -t overlay overlay -o lowerdir={ROOT},upperdir={over}/upper,workdir={over}/work {over}/root
mount --bind {caps} {caps}
mount --bind {over}/home {over}/home
mount --bind {over}/tmp /tmp
for dir in /var/tmp /dev/shm; do mount -t tmpfs tmpfs $dir; done
for dir in $(findmnt -rno TARGET,FSTYPE | awk '$2 ~ /^(ext4|xfs|btrfs|tmpfs)$/ {{print $1}}'); do
  case $dir in {caps}|{over}/home|/tmp|/var/tmp|/dev/shm) ;; *) mount -o remount,bind,ro "$dir" 2>/dev/null || if [ -w "$dir" ]; then echo "sweep: $dir stays writable"; exit 97; fi ;; esac
done
for dir in {ROOT}/work "$HOME" {ROOT.parent} /usr/local; do
  if touch $dir/.sweep-probe 2>/dev/null; then echo "sweep: $dir is writable"; exit 97; fi
done
cd {over}/root
chmod a-x artifacts/node/115/hl-node
mkdir -p work/tmp
export TMPDIR=$PWD/work/tmp
exec timeout -k 5 {limit} bash {out}/commands.sh
'''
    t0 = time.time()
    with (out / 'log').open('w') as log:
        code = subprocess.run(['nice', '-n', '8', 'unshare', '-rmnpf', '--kill-child', '--mount-proc', 'bash', '-c', inner], env=env, stdout=log,
                              stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL).returncode
    if code == 97: raise SystemExit((out / 'log').read_text(encoding="utf-8")[-300:])
    n = len(list(caps.iterdir())); t1 = time.time()
    _, found, refused = H.scan(caps)
    for row in found.values(): row['build'] = name
    shutil.copy(out / 'log', out.with_suffix('.log')); shutil.copy(out / 'commands.sh', out.with_suffix('.sh'))
    wipe(out)
    doc = dict(name=name, exit=code, objects=n, seconds=round(t1 - t0), scan=round(time.time() - t1), refused=refused, records=[found[s] for s in sorted(found)])
    out.with_suffix('.json').write_text(json.dumps(doc) + '\n', encoding="utf-8")
    return name, doc

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('list'); ap.add_argument('out'); ap.add_argument('--lanes', type=int, default=4)
    ap.add_argument('--limit', type=int, default=150); a = ap.parse_args()
    H.setup(); need = H.G['need']; Path(a.out).mkdir(parents=True, exist_ok=True); base = str(Path(a.out).resolve())
    sys.path.insert(0, str(ROOT / 'research/work-items/RE-003-node115-elf-data-core-dec24-w1')); import rebuild
    (Path(base) / 'vendored.json').write_text(json.dumps([[list(k), str(v)] for k, v in rebuild.vendored().items()]), encoding="utf-8")
    have, eb, lb = set(), 0, 0
    names = list(dict.fromkeys(Path(a.list).read_text(encoding="utf-8").split()))
    with ProcessPoolExecutor(a.lanes) as ex:
        for name, doc in ex.map(replay, [(n, base, a.limit) for n in names]):
            if doc is None: doc = json.loads((Path(base) / (name.replace('/', '_') + '.json')).read_text(encoding="utf-8"))
            for r in doc['records']:
                if r['start'] in have: continue
                have.add(r['start']); e, l = need.get(r['start'], (0, 0)); eb += e and len(r['fde']) // 2; lb += l and len(r['lsda'] or '') // 2
            print(name, 'exit', doc['exit'], 'objs', doc['objects'], f"{doc['seconds']}s+{doc['scan']}s", 'rec', len(doc['records']), '| total', len(have), eb, lb, dict(doc['refused']), flush=True)
