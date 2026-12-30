"""RE-010 #3924: compile the open action-dispatch packets with their own verifiers and compare unwind records.

For each line of packets.txt (packet, optional script name, optional flags), this runs that packet's script (verify.py
unless the line names another, such as census.py, or a shell script such as rebuild.sh or build.sh, run with bash, which gets a build directory inside the kept
directory and builds with -Csave-temps) with the flags (never --write)
in a child process whose tempfile.TemporaryDirectory keeps its directory (created where the script asks, listed in
keep/dirs.txt), copies every ELF relocatable object the
verifier compiled into work/action-dispatch-unwind/objs/<packet>, deletes the build directory, and hands the objects
to RE-002-node115-unwind-comparison/compare.py (Ledger.add_objects, ledger work/action-dispatch-unwind/ledger.pickle).
That code binds a compiled function only when its body equals a registered window outside relocation fields and then
compares CIE, call frame program and LSDA with the node's record. Exports objects.tsv: one row per registry window of
component action-dispatch that got a compiled record, with the best result (equal, then padding, then the rest).
Needs rustc/cargo 1.95.0 and each packet's offline dependencies; prints one line per packet.
"""
import argparse
import csv
import importlib.util
import os
import runpy
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
ITEMS = PACKET.parent
WORK = ROOT / 'work' / 'action-dispatch-unwind'
RANK = {'equal': 0, 'padding': 1}


def split_line(line):
    packet, *rest = line.split()
    script = rest.pop(0) if rest and rest[0].endswith(('.py', '.sh')) else 'verify.py'
    return packet, script, rest


SHIM = 'case " $* " in *" --crate-name ___ "*|*" -vV "*|*" --version "*|*" --print"*) X= ;; *) X=-Csave-temps ;; esac'


def save_temps(keep):
    """+save-temps: verifiers that link an executable leave no relocatable object. This adds -Csave-temps (which
    keeps every codegen object, after thin LTO too, and does not change code generation) to each rustc call: through
    RUSTC_WRAPPER for cargo and through a rustc shim first on PATH for direct calls."""
    shim = keep / 'shim'
    shim.mkdir(parents=True, exist_ok=True)
    path = os.environ.get('PATH', '')
    (shim / 'rustc').write_text(chr(35) + '!/bin/sh' + chr(10) + SHIM + chr(10) + 'PATH=' + shlex.quote(path) +
                                ' exec rustc "$@" $X' + chr(10), encoding="utf-8")
    (shim / 'wrap').write_text(chr(35) + '!/bin/sh' + chr(10) + SHIM + chr(10) + 'exec "$@" $X' + chr(10), encoding="utf-8")
    for name in ('rustc', 'wrap'):
        (shim / name).chmod(0o755)
    os.environ['PATH'] = str(shim) + os.pathsep + path
    os.environ['RUSTC_WRAPPER'] = str(shim / 'wrap')


def run_one(packet, script, keep, flags):
    keep.mkdir(parents=True, exist_ok=True)

    class Keep:
        def __init__(self, suffix=None, prefix=None, dir=None, **k):
            base = Path(dir) if dir is not None else keep
            self.name = tempfile.mkdtemp(suffix=suffix, prefix=prefix or 'unwind-keep-', dir=base)
            with open(keep / 'dirs.txt', 'a') as out:
                out.write(self.name + chr(10))

        def __enter__(self):
            return self.name

        def __exit__(self, *a):
            return False

        def cleanup(self):
            pass
    tempfile.TemporaryDirectory = Keep
    if '+save-temps' in flags:
        flags = [f for f in flags if f != '+save-temps']
        save_temps(keep)
    verify = ITEMS / packet / script
    if script.endswith('.sh'):
        os.chdir(ROOT)
        subprocess.run(['bash', str(verify), str(keep / 'build'), *flags], check=True)
        return
    sys.argv = [str(verify)] + flags
    sys.path.insert(0, str(verify.parent))
    os.chdir(ROOT)
    runpy.run_path(str(verify), run_name='__main__')


def compare_module():
    spec = importlib.util.spec_from_file_location('unwind_survey', ITEMS / 'RE-002-node115-unwind-comparison' / 'compare.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def collect(packets):
    for line in packets:
        packet, script, flags = split_line(line)
        if '--write' in flags:
            raise SystemExit('refusing --write')
        objs, keep = WORK / 'objs' / packet, WORK / 'keep'
        # The cache key is the whole packets.txt line, not the packet name
        # alone: editing a packet's script or flags must recollect, or the
        # ledger keeps comparing objects the old command compiled.
        key_file = WORK / 'objs' / (packet + '.key')
        key = '\0'.join([script, *flags])
        if objs.exists() and any(objs.iterdir()) and key_file.exists() \
                and key_file.read_text(encoding="utf-8") == key:
            continue
        shutil.rmtree(objs, ignore_errors=True)
        shutil.rmtree(keep, ignore_errors=True)
        log = WORK / 'logs' / (packet + '.log')
        log.parent.mkdir(parents=True, exist_ok=True)
        with open(log, 'w') as out:
            rc = subprocess.run([sys.executable, __file__, '--run-one', packet, script, str(keep), *flags], stdout=out,
                                stderr=subprocess.STDOUT, timeout=1800).returncode
        objs.mkdir(parents=True)
        n = 0
        listed = (keep / 'dirs.txt').read_text(encoding="utf-8").split() if (keep / 'dirs.txt').exists() else []
        dirs = [keep] + [Path(x) for x in listed]
        found = sorted({p for d in dirs if d.exists() for p in d.rglob('*.o')})
        for path in found:
            blob = path.read_bytes()
            if blob[:4] == bytes.fromhex('7f454c46') and blob[16] == 1:
                n += 1
                (objs / ('%d-%s' % (n, path.name))).write_bytes(blob)
        for d in dirs:
            shutil.rmtree(d, ignore_errors=True)
        key_file.parent.mkdir(parents=True, exist_ok=True)
        key_file.write_text(key, encoding="utf-8")
        print(packet, 'verify exit', rc, 'objects', n, flush=True)


def compare(packets):
    mod = compare_module()
    pickle = WORK / 'ledger.pickle'
    saved = pickle.stat().st_mtime if pickle.exists() else 0
    ledger = mod.Ledger(mod.unwind.load_target(), path=pickle)
    # Objects collected after the last ledger save are compared again (adding a record twice keeps one row), and a
    # packet whose earlier run gave no object added nothing, so it is compared again too.
    fresh = {line.split()[0] for line in packets if (WORK / 'objs' / line.split()[0]).exists()
             and (WORK / 'objs' / line.split()[0]).stat().st_mtime > saved}
    done = {h['name'] for h in ledger.harnesses if h.get('functions')} - {'research/work-items/' + p for p in fresh}
    for line in packets:
        packet = line.split()[0]
        name = 'research/work-items/' + packet
        if name in done:
            continue
        row = ledger.add_objects(name, list(mod.objects(WORK / 'objs' / packet)))
        print(packet, 'functions', row['functions'], 'bound', row['bound'], 'new_windows', row['new_windows'],
              'new_equal', row['new_equal'], flush=True)
        ledger.save()
    return ledger


def export(ledger, merge=False, starts=None):
    """merge (with --packets): keep each committed objects.tsv row unless the fresh ledger has a better one; starts
    (ledger.py windows()) adds windows registered after the last ledger.tsv refresh."""
    kept = {}
    if merge:
        for r in csv.DictReader(open(PACKET / 'objects.tsv'), delimiter='\t'):
            kept[int(r['start'], 16)] = [r['start'], r['result'], r['record'], r['symbol'], r['packet']]
    if starts is None:
        starts = [int(r['start'], 16) for r in csv.DictReader(open(PACKET / 'ledger.tsv'), delimiter='\t')]
    out = ['start\tresult\trecord\tsymbol\tpacket']
    for s in sorted(set(starts) | set(kept)):
        cands = ledger.rows.get(s)
        row = kept.get(s)
        if cands:
            rec, (result, h, symbol, _) = min(cands.items(), key=lambda kv: (RANK.get(kv[1][0], 9), kv[1][0], kv[0]))
            if row is None or RANK.get(result, 9) < RANK.get(row[1], 9):
                row = [hex(s), result, rec, symbol, ledger.harnesses[h]['name'].split('/', 2)[-1]]
        if row is not None:
            out.append('\t'.join(row))
    (PACKET / 'objects.tsv').write_text('\n'.join(out) + '\n', encoding="utf-8")
    print('exported', len(out) - 1, 'action-dispatch windows')


def main():
    if sys.argv[1:2] == ['--run-one']:
        packet, script, keep, *flags = sys.argv[2:]
        return run_one(packet, script, Path(keep), flags)
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--export-only', action='store_true')
    ap.add_argument('--packets', nargs='+', help='only these packets.txt lines (by packet name); merge into objects.tsv')
    args = ap.parse_args()
    packets = [x for x in (PACKET / 'packets.txt').read_text(encoding="utf-8").splitlines() if x.strip()]
    starts = None
    if args.packets:
        packets = [x for x in packets if x.split()[0] in args.packets]
        sys.path.insert(0, str(PACKET))
        import ledger as ledger_mod
        starts = sorted(ledger_mod.windows())
    if not args.export_only:
        collect(packets)
    export(compare(packets), merge=bool(args.packets), starts=starts)


if __name__ == '__main__':
    main()
