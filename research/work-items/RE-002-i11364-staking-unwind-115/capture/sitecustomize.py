"""Loaded by packet build commands that capture.py runs: after every rustc or cargo subprocess, copy the new
x86-64 relocatable objects and rlib archives it left in its working, output or target directories into UNWIND_CAPTURE."""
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


def _collect(words, kwargs, began):
    if not DEST or not any(('rustc' in w or 'cargo' in w) for w in words[:3]):
        return
    seen = set()
    for folder in _folders(words, kwargs):
        try:
            folder = folder.resolve()
        except OSError:
            continue
        if folder in STOP or not folder.is_dir() or folder in seen:
            continue
        seen.add(folder)
        for path in [*folder.rglob('*.o'), *folder.rglob('*.rlib')]:
            try:
                if path.stat().st_mtime < began - 1:
                    continue
                with open(path, 'rb') as f:
                    head = f.read(20)
            except OSError:
                continue
            if head[:4] == b'\x7fELF' and head[16:20] == b'\x01\x00\x3e\x00' or head[:8] == b'!<arch>\n':
                n = len(os.listdir(DEST)) if os.path.isdir(DEST) else 0
                os.makedirs(DEST, exist_ok=True)
                shutil.copyfile(path, os.path.join(DEST, f'{n:06d}-{path.name}'))


def _wrap(fn):
    def inner(args, *a, **kw):
        began = time.time()
        try:
            return fn(args, *a, **kw)
        finally:
            try:
                _collect(_words(args), kw, began)
            except Exception:
                pass
    return inner


if DEST:
    subprocess.run = _wrap(subprocess.run)
    subprocess.check_call = _wrap(subprocess.check_call)
    subprocess.check_output = _wrap(subprocess.check_output)
    subprocess.call = _wrap(subprocess.call)
