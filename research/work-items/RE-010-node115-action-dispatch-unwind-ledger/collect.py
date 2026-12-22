"""RE-010 #3924: compile the open action-dispatch packets with their own verifiers and compare unwind records.

For each line of packets.txt (packet, optional script name, optional flags), this runs that packet's script (verify.py
unless the line names another, such as census.py) with the flags (never --write)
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
    script = rest.pop(0) if rest and rest[0].endswith('.py') else 'verify.py'
    return packet, script, rest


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
    verify = ITEMS / packet / script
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
        if objs.exists():
            continue
        shutil.rmtree(keep, ignore_errors=True)
        log = WORK / 'logs' / (packet + '.log')
        log.parent.mkdir(parents=True, exist_ok=True)
        with open(log, 'w') as out:
            rc = subprocess.run([sys.executable, __file__, '--run-one', packet, script, str(keep), *flags], stdout=out,
                                stderr=subprocess.STDOUT, timeout=1800).returncode
        objs.mkdir(parents=True)
        n = 0
        listed = (keep / 'dirs.txt').read_text().split() if (keep / 'dirs.txt').exists() else []
        dirs = [keep] + [Path(x) for x in listed]
        found = sorted({p for d in dirs if d.exists() for p in d.rglob('*.o')})
        for path in found:
            blob = path.read_bytes()
            if blob[:4] == bytes.fromhex('7f454c46') and blob[16] == 1:
                n += 1
                (objs / ('%d-%s' % (n, path.name))).write_bytes(blob)
        for d in dirs:
            shutil.rmtree(d, ignore_errors=True)
        print(packet, 'verify exit', rc, 'objects', n, flush=True)


def compare(packets):
    mod = compare_module()
    ledger = mod.Ledger(mod.unwind.load_target(), path=WORK / 'ledger.pickle')
    done = {h['name'] for h in ledger.harnesses}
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


def export(ledger):
    starts = [int(r['start'], 16) for r in csv.DictReader(open(PACKET / 'ledger.tsv'), delimiter='\t')]
    out = ['start\tresult\trecord\tsymbol\tpacket']
    for s in starts:
        cands = ledger.rows.get(s)
        if not cands:
            continue
        rec, (result, h, symbol, _) = min(cands.items(), key=lambda kv: (RANK.get(kv[1][0], 9), kv[1][0], kv[0]))
        out.append('\t'.join([hex(s), result, rec, symbol, ledger.harnesses[h]['name'].split('/')[-1]]))
    (PACKET / 'objects.tsv').write_text('\n'.join(out) + '\n')
    print('exported', len(out) - 1, 'action-dispatch windows')


def main():
    if sys.argv[1:2] == ['--run-one']:
        packet, script, keep, *flags = sys.argv[2:]
        return run_one(packet, script, Path(keep), flags)
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--export-only', action='store_true')
    args = ap.parse_args()
    packets = [x for x in (PACKET / 'packets.txt').read_text().splitlines() if x.strip()]
    if not args.export_only:
        collect(packets)
    export(compare(packets))


if __name__ == '__main__':
    main()
