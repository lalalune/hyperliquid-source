"""Run one replay script of each open assets packet and add the objects it leaves behind to the sweep ledger.

  UNWIND_SWEEP_WORK=LEDGER python3 -B ingest_replays.py SCRIPT OPEN_LIST [--out-arg]

SCRIPT is a file name such as replay.sh. OPEN_LIST holds lines 'COUNT PACKET' (the output of verify.py --open
without its first line). For each listed packet that has research/work-items/PACKET/SCRIPT, the script runs
from the repository root with bash (420 s limit). Every directory it creates under work/ or under TMPDIR is
searched for .o files, which go to verify.py --ingest-objects under the name PACKET/SCRIPT. The directories
are deleted afterwards. The exit code of the replay does not matter: a function binds to a #115 window only when
its code equals the window outside relocation fields. Only the replay scripts and rustc run; the captured
node is parsed, never executed. With --out-arg the script gets one argument, a new path work/uaN (for build.sh
scripts that take an output prefix).
"""
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

V = 'research/work-items/RE-002-i11364-unwind-sweep-assets/verify.py'


def main():
    script_name, open_list = sys.argv[1], sys.argv[2]
    out_arg = '--out-arg' in sys.argv[3:]
    ledger = Path(os.environ['UNWIND_SWEEP_WORK']).resolve()
    scratch = Path(os.environ.get('TMPDIR', '/tmp')).resolve()
    work = Path('work')
    work.mkdir(exist_ok=True)
    for index, line in enumerate(open(open_list)):
        _, packet = line.split()
        script = Path('research/work-items') / packet / script_name
        if not script.exists():
            continue
        before_w, before_t = set(sorted(work.iterdir())), set(sorted(scratch.iterdir()))
        began = time.time()
        try:
            extra = [f'work/ua{index}'] if out_arg else []
            rc = subprocess.run(['bash', str(script)] + extra, capture_output=True, text=True, timeout=420).returncode
        except subprocess.TimeoutExpired:
            rc = 'timeout'
        new = sorted(set(sorted(work.iterdir())) - before_w) + sorted(
            d for d in set(sorted(scratch.iterdir())) - before_t if d.resolve() != ledger)
        dirs = [str(d) for d in new if d.is_dir()]
        count = sum(1 for d in dirs for _ in sorted(Path(d).rglob('*.o')))
        shown = [str(d).replace(str(scratch), 'TMPDIR') for d in new]
        print(f'== {packet} {script_name} exit {rc} {int(time.time() - began)}s new {shown} objects {count}', flush=True)
        if count:
            out = subprocess.run(['python3', '-B', V, '--ingest-objects', f'research/work-items/{packet}/{script_name}']
                                 + dirs, capture_output=True, text=True)
            lines = (out.stdout + out.stderr).strip().splitlines()
            print(lines[-1] if lines else 'no output', flush=True)
        for d in new:
            if d.is_dir():
                shutil.rmtree(d, ignore_errors=True)
            else:
                d.unlink(missing_ok=True)


if __name__ == '__main__':
    main()
