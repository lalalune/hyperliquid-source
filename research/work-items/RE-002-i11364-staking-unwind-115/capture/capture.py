"""Run the build commands of builds.json in a scratch worktree and feed every object they compile to the ledger.

  capture.py WORKTREE [PACKET...]

WORKTREE is a git worktree of this checkout (git worktree add --detach DIR HEAD), so packet scripts that write
their own outputs never touch this checkout. Each command runs at the worktree root with sitecustomize.py on
PYTHONPATH (it copies new objects after each rustc or cargo subprocess) and {out} replaced by a scratch folder;
afterwards the objects below {out} and the worktree work/ folder are added as well. Exit codes are logged, not
required: a check that fails after compiling still leaves its objects.
"""
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import run  # noqa: E402

compare = run.compare


def main():
    tree = Path(sys.argv[1]).resolve()
    builds = json.loads((HERE / 'builds.json').read_text())
    only = set(sys.argv[2:])
    target = compare.unwind.load_target()
    ledger = compare.Ledger(target, compare.WORK / 'ledger.pickle')
    done = {h['name'] for h in ledger.harnesses if not h['note'].endswith(' 0 objects')}
    scratch = compare.WORK / 'capture'
    for packet, commands in builds.items():
        name = 'capture:' + packet
        if (only and packet not in only) or name in done:
            continue
        if any(h['name'] == name for h in ledger.harnesses):
            name += ' (retry)'
            if name in done:
                continue
        shutil.rmtree(scratch, ignore_errors=True)
        out, objs, tmp = scratch / 'out', scratch / 'objects', scratch / 'tmp'
        for d in (out, objs, tmp):
            d.mkdir(parents=True)
        env = dict(os.environ, PYTHONPATH=str(HERE), UNWIND_CAPTURE=str(objs), TMPDIR=str(tmp),
                   UNWIND_CAPTURE_STOP=os.pathsep.join([str(tree), str(Path.home())]))
        began, notes = time.time(), []
        work_before = {}
        if (tree / 'work').is_dir():
            for q in (tree / 'work').rglob('*.o'):
                try:
                    st = q.stat()
                except OSError:
                    continue
                work_before[q] = (st.st_mtime_ns, st.st_size)
        for command in commands:
            words = [w.replace('{out}', str(out)) for w in command]
            try:
                r = subprocess.run(words, cwd=tree, env=env, capture_output=True, text=True, timeout=1500)
                tail = [line for line in r.stderr.splitlines() if line.strip()][-1:] if r.returncode else []
                notes.append(f'exit {r.returncode}' + ''.join(': ' + t.replace(str(tree) + '/', '')[:120] for t in tail))
            except subprocess.TimeoutExpired:
                notes.append('timeout')
        blobs = list(compare.objects(objs)) + list(compare.objects(out))
        for rlib in sorted(objs.glob('*.rlib')):
            blobs += list(compare.archive(rlib))
        if (tree / 'work').is_dir():
            # Only objects this packet's commands wrote: the old began-1
            # window also fed the previous packet's last-second objects
            # from the persistent worktree work/ tree to this packet.
            blobs += [p.read_bytes() for p in sorted((tree / 'work').rglob('*.o'))
                      if work_before.get(p) != (p.stat().st_mtime_ns, p.stat().st_size)
                      and p.read_bytes()[:4] == b'\x7fELF']
        row = ledger.add_objects(name, blobs, '; '.join(notes) + f'; {len(blobs)} objects', time.time() - began)
        print(json.dumps(row, sort_keys=True), flush=True)
        ledger.save()
    shutil.rmtree(scratch, ignore_errors=True)


if __name__ == '__main__':
    main()
