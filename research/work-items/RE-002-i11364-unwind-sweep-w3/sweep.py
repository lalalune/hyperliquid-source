#!/usr/bin/env python3
"""Offline builds behind results.tsv. Every rebuilt object is only read; nothing here runs the node.

  sweep.py crates LIST OUT [--shard I/N]     one release build per line of LIST: DIR or DIR@UNITS
  sweep.py commands LIST OUT [--shard I/N] [--limit SECONDS]   per packet name in LIST, the build commands of its own README

DIR@UNITS sets thin LTO, opt-level 3, overflow checks and the codegen-unit count (`native` keeps the
crate's own count). `commands` runs in a throwaway overlay of the checkout, without network and with
the node's execute bit removed; /tmp is private there and every other path is read-only.
rustc_shim.py stands in for rustc and keeps each object.
OUT/ledger.pickle is the input of `verify.py --report`.
"""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify import HERE, ROOT, compare, others, unwind, w1  # noqa: E402

SKIP = re.compile(r'cargo (\+\S+ )?(test|clippy|fmt|fetch|audit)|\bmake\b|unittest|pytest|\bgh\b|\bgit\b|curl|wget|'
                  r'objdump|rustup|pip3? |register|catalogue|apt|sudo|ssh')


def commands(packet):
    """Shell lines of the fenced or indented blocks in a packet's README, without tests, network and registry
    steps. A packet that names no command gets its build.sh with an output directory."""
    folder = HERE.parent / packet
    text = (folder / 'README.md').read_text(errors='replace')
    blocks = re.findall(r'^```(?:sh|bash|console|shell|text|)?\n(.*?)^```', text, re.M | re.S)
    blocks += ['\n'.join(re.findall(r'^ {4}(\S.*|\s+\S.*)$', re.sub(r'^```.*?^```', '', text, flags=re.M | re.S), re.M))]
    lines = []
    for block in blocks:
        for line in re.sub(r'\\\n', '  ', block).splitlines():
            line = re.sub(r'^\s*\$ ', '', line)
            if line.strip() and not SKIP.search(line):
                lines.append(line)
    if (folder / 'build.sh').is_file() and not any('build.sh' in line for line in lines):
        lines.append(f'bash research/work-items/{packet}/build.sh work/out')
    return '\n'.join(lines) + '\n'


def crate(ledger, entry):
    folder, _, units = entry.partition('@')
    for key in [k for k in os.environ if k.startswith('CARGO_PROFILE_RELEASE')]:
        del os.environ[key]
    if units:
        profile = dict(LTO='thin', OPT_LEVEL='3', OVERFLOW_CHECKS='true', DEBUG='0')
        if units != 'native':
            profile['CODEGEN_UNITS'] = units
        os.environ.update({f'CARGO_PROFILE_RELEASE_{k}': v for k, v in profile.items()})
    w1.build_crate_once(ledger, ROOT / folder, 4)
    ledger.harnesses[-1]['name'] = entry


def replay(ledger, packet, out, limit):
    caps, over, script = out / 'objects', out / 'overlay', out / 'commands.sh'

    def wipe():
        for path in (caps, over):
            subprocess.run(['unshare', '-r', 'rm', '-rf', str(path)], check=True)
    wipe()
    for path in (caps, *(over / d for d in ('upper', 'work', 'root', 'cargo-upper', 'cargo-work', 'tmp'))):
        path.mkdir(parents=True)
    script.write_text(commands(packet))
    shims = out / 'bin'
    shims.mkdir(exist_ok=True)
    shutil.copy(HERE / 'rustc_shim.py', shims / 'rustc')
    (shims / 'rustc').chmod(0o755)
    env = dict(os.environ, CAPDIR=str(caps), REAL_RUSTC=shutil.which('rustc'), RUSTC_WRAPPER=str(shims / 'rustc'),
               PATH=f"{shims}:{os.environ['PATH']}", CARGO_BUILD_JOBS='4', PYTHONDONTWRITEBYTECODE='1')
    cargo = Path(os.environ.get('CARGO_HOME') or Path.home() / '.cargo')
    # Only the overlays, a private /tmp and CAPDIR are writable: README commands may name fixed outside paths.
    inner = f'''set -e
mount -t overlay overlay -o lowerdir={ROOT},upperdir={over}/upper,workdir={over}/work {over}/root
mount -t overlay overlay -o lowerdir={cargo},upperdir={over}/cargo-upper,workdir={over}/cargo-work {cargo}
mount --bind {caps} {caps}
mount --bind {over}/tmp /tmp
for dir in /var/tmp /dev/shm; do mount -t tmpfs tmpfs $dir; done
for dir in $(findmnt -rno TARGET,FSTYPE | awk '$2 ~ /^(ext4|xfs|btrfs|tmpfs)$/ {{print $1}}'); do
  case $dir in {caps}|/tmp|/var/tmp|/dev/shm) ;; *) mount -o remount,bind,ro $dir ;; esac
done
for dir in {ROOT}/work "$HOME" {ROOT.parent} /usr/local; do
  if touch $dir/.sweep-probe 2>/dev/null; then echo "sweep: $dir is writable"; exit 97; fi
done
cd {over}/root
chmod a-x artifacts/node/115/hl-node
mkdir -p work/tmp
export TMPDIR=$PWD/work/tmp
exec timeout -k 5 {limit} bash {script}
'''
    began = time.time()
    with (out / 'last.log').open('w') as log:
        code = subprocess.run(['unshare', '-rmnpf', '--kill-child', '--mount-proc', 'bash', '-c', inner], env=env,
                              stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL).returncode
    if code == 97:
        sys.exit((out / 'last.log').read_text()[-500:])
    # A packet's own check may fail after its build; the objects are complete by then.
    ledger.add_objects(f'research/work-items/{packet} (README commands' + (f', {limit} s)' if limit != 420 else ')'), list(compare.objects(caps)),
                       f'exit {code}' if code else '', time.time() - began)
    wipe()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('kind', choices=('crates', 'commands'))
    ap.add_argument('list', type=Path)
    ap.add_argument('out', type=Path)
    ap.add_argument('--shard', default='0/1')
    ap.add_argument('--limit', type=int, default=420, help='seconds per README')
    args = ap.parse_args()
    os.environ.update(CARGO_NET_OFFLINE='true', CARGO_INCREMENTAL='0')
    cargo, compare.SAME = compare.cargo, ('equal',)  # Keep the compiled record of padding windows too.
    compare.cargo = lambda folder, env, *words: 'offline' if words[0] == 'fetch' else cargo(folder, env, *words)
    w1.WORK = out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    target = unwind.load_target()
    ledger = w1.make_filtered_ledger(target, others(target))
    done = {h['name'].split(' (')[0].removeprefix('research/work-items/') for h in ledger.harnesses}
    shard, count = map(int, args.shard.split('/'))
    for entry in args.list.read_text().split()[shard::count]:
        if entry.removeprefix('research/work-items/') in done:
            continue
        built = out / 'cargo-target'
        if built.exists() and sum(p.stat().st_size for p in sorted(built.rglob('*')) if p.is_file()) > 18e8:
            shutil.rmtree(built)
        crate(ledger, entry) if args.kind == 'crates' else replay(ledger, entry, out, args.limit)
        ledger.save()
        row = ledger.harnesses[-1]
        print(row['name'], row['functions'], row['bound'], row['new_windows'], row['new_equal'], row['note'], flush=True)


if __name__ == '__main__':
    main()
