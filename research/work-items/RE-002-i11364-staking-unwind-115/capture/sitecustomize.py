"""Loaded by packet build commands that capture.py runs: after every rustc or cargo subprocess, copy the new
x86-64 relocatable objects and rlib archives it left in its working, output or target directories into UNWIND_CAPTURE."""
import hashlib
import os
import shutil
import subprocess
import time
from pathlib import Path

DEST = os.environ.get('UNWIND_CAPTURE')
STOP = {Path(p).resolve() for p in os.environ.get('UNWIND_CAPTURE_STOP', '').split(os.pathsep) if p}


def _words(args):
    if isinstance(args, (str, bytes)):
        return str(args).split()
    return [str(a) for a in args]


def _folders(words, kwargs):
    out = []
    cwd = kwargs.get('cwd')
    out.append(Path(cwd) if cwd else Path.cwd())
    for i, w in enumerate(words):
        if w in ('-o', '--out-dir', '--target-dir') and i + 1 < len(words):
            p = Path(words[i + 1])
            p = p if p.is_absolute() else out[0] / p
            out.append(p if w != '-o' else p.parent)
        elif w.startswith('--out-dir='):
            out.append(Path(w.split('=', 1)[1]))
    env = kwargs.get('env') or os.environ
    if env.get('CARGO_TARGET_DIR'):
        out.append(Path(env['CARGO_TARGET_DIR']))
    return out


def _targets(words, kwargs):
    seen = set()
    for folder in _folders(words, kwargs):
        try:
            folder = folder.resolve()
        except OSError:
            continue
        if folder in STOP or not folder.is_dir() or folder in seen:
            continue
        seen.add(folder)
        yield from sorted(folder.rglob('*.o'))
        yield from sorted(folder.rglob('*.rlib'))


def _snapshot(words, kwargs):
    snap = {}
    if not DEST or not any(('rustc' in w or 'cargo' in w) for w in words[:3]):
        return snap
    for path in _targets(words, kwargs):
        try:
            st = path.stat()
        except OSError:
            continue
        snap[path] = (st.st_mtime_ns, st.st_size)
    return snap


def _collect(words, kwargs, before):
    if not DEST or not any(('rustc' in w or 'cargo' in w) for w in words[:3]):
        return
    for path in _targets(words, kwargs):
        try:
            st = path.stat()
            # Only what this invocation wrote: the old began-1 window
            # re-copied the previous invocation's last-second objects.
            if before.get(path) == (st.st_mtime_ns, st.st_size):
                continue
            blob = path.read_bytes()
        except OSError:
            continue
        head = blob[:20]
        if head[:4] == b'\x7fELF' and head[16:20] == b'\x01\x00\x3e\x00' or head[:8] == b'!<arch>\n':
            # Content-addressed name: the old count-based name let two
            # concurrent collectors pick the same n and overwrite
            # different objects that share a filename.
            os.makedirs(DEST, exist_ok=True)
            dest = os.path.join(
                DEST, f'{hashlib.sha256(blob).hexdigest()[:16]}-{path.name}')
            if not os.path.exists(dest):
                with open(dest, 'wb') as f:
                    f.write(blob)


def _wrap(fn):
    def inner(args, *a, **kw):
        try:
            before = _snapshot(_words(args), kw)
        except Exception:
            before = {}
        try:
            return fn(args, *a, **kw)
        finally:
            try:
                _collect(_words(args), kw, before)
            except Exception:
                pass
    return inner


if DEST:
    subprocess.run = _wrap(subprocess.run)
    subprocess.check_call = _wrap(subprocess.check_call)
    subprocess.check_output = _wrap(subprocess.check_output)
    subprocess.call = _wrap(subprocess.call)
