"""Rebuild the staking packets of the unwind capture list and keep every x86-64 object they compile.

  collect.py WORKTREE OUT [PACKET...]

Runs the build commands of RE-002-i11364-staking-unwind-115/capture/builds.json (the same commands and the same
sitecustomize.py object hook that capture.py uses) in WORKTREE, a scratch git worktree of this checkout, and writes
the distinct objects of packet number k (1-based position in builds.json), including the ELF members of any rlib,
to OUT/b<100+k>/x86_64-unknown-linux-gnu/release/deps/, the layout that replay.py hands to the RE-001 literal
comparison (100+k because that comparison reads build 5 from a b5-linked folder). OUT/builds.tsv lists k, packet, object count and the exit notes. Exit codes are logged, not required.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
CAPTURE = HERE.with_name("RE-002-i11364-staking-unwind-115") / "capture"
sys.path.insert(0, str(HERE.with_name("RE-002-node115-unwind-comparison")))
import compare  # noqa: E402

BUILDS = json.loads((CAPTURE / "builds.json").read_text())


def main():
    tree, out = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    only = set(sys.argv[3:])
    if not only <= set(BUILDS):
        raise ValueError('unknown packet: ' + ', '.join(sorted(only - set(BUILDS))))
    out.mkdir(parents=True, exist_ok=True)
    table = out / "builds.tsv"
    rows = dict(line.split("\t", 1) for line in table.read_text().splitlines()) if table.exists() else {}
    for k, (packet, commands) in enumerate(BUILDS.items(), 1):
        # builds.tsv is keyed by position k; only skip when the row still
        # names this packet. Inserting/reordering builds.json entries
        # otherwise reuses the previous packet's objects under a new name.
        if (only and packet not in only) or (not only and str(k) in rows
                                             and rows[str(k)].split("\t")[0] == packet):
            continue
        scratch = out / "scratch"
        shutil.rmtree(scratch, ignore_errors=True)
        work, objs, tmp = scratch / "out", scratch / "objects", scratch / "tmp"
        for d in (work, objs, tmp):
            d.mkdir(parents=True)
        env = dict(os.environ, PYTHONPATH=str(CAPTURE), UNWIND_CAPTURE=str(objs), TMPDIR=str(tmp),
                   UNWIND_CAPTURE_STOP=os.pathsep.join([str(tree), str(Path.home())]))
        began, notes = time.time(), []
        work_before = {}
        if (tree / "work").is_dir():
            for q in (tree / "work").rglob("*.o"):
                try:
                    st = q.stat()
                except OSError:
                    continue
                work_before[q] = (st.st_mtime_ns, st.st_size)
        for command in commands:
            words = [w.replace("{out}", str(work)) for w in command]
            try:
                r = subprocess.run(words, cwd=tree, env=env, capture_output=True, text=True, timeout=1500)
                notes.append(f"exit {r.returncode}")
            except subprocess.TimeoutExpired:
                notes.append("timeout")
        blobs = list(compare.objects(objs)) + list(compare.objects(work))
        for rlib in sorted(objs.glob("*.rlib")):
            blobs += list(compare.archive(rlib))
        if (tree / "work").is_dir():
            # Only objects this packet's commands wrote: the old began-1
            # window also swept up the previous packet's last-second
            # objects from the persistent worktree work/ tree.
            blobs += [p.read_bytes() for p in sorted((tree / "work").rglob("*.o"))
                      if work_before.get(p) != (p.stat().st_mtime_ns, p.stat().st_size)
                      and p.read_bytes()[:4] == b"\x7fELF"]
        deps = out / f"b{100 + k}" / "x86_64-unknown-linux-gnu/release/deps"
        shutil.rmtree(out / f"b{100 + k}", ignore_errors=True)
        deps.mkdir(parents=True)
        seen = set()
        for blob in blobs:
            h = hashlib.sha256(blob).hexdigest()
            if h not in seen:
                seen.add(h)
                (deps / f"{len(seen):05d}-{h[:12]}.o").write_bytes(blob)
        note = "; ".join(notes)
        rows[str(k)] = f"{packet}\t{len(seen)}\t{note}"
        table.write_text("".join(f"{i}\t{rows[i]}\n" for i in sorted(rows, key=int)))
        print(k, packet, len(seen), "; ".join(notes), round(time.time() - began), flush=True)
    shutil.rmtree(out / "scratch", ignore_errors=True)


if __name__ == "__main__":
    main()
