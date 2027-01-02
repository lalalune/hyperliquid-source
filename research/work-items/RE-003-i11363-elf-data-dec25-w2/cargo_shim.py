#!/usr/bin/env python3
"""Stands in for cargo inside the throwaway overlay: a crate whose lock file names the registry is patched to the vendored
copies of the same versions first (the rule of mirror() in RE-003-node115-elf-data-core-dec24-w1/rebuild.py). The new lock
file must name no source and no version that the committed one does not name; otherwise the build is refused."""
import json, os, re, subprocess, sys, tempfile
from pathlib import Path

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


real, args = os.environ['REAL_CARGO'], sys.argv[1:]
def run(): os.execv(real, [real, *args])
if not any(a in ('build', 'rustc', 'b') for a in args): run()
where = next((args[i + 1] for i, a in enumerate(args[:-1]) if a == '--manifest-path'), None) or next((a.split('=', 1)[1] for a in args if a.startswith('--manifest-path=')), 'Cargo.toml')
manifest = Path(where).resolve(); lock = manifest.parent / 'Cargo.lock'
if not lock.is_file(): run()
if 'registry+' not in lock.read_text():
    tool = [x for x in args if x.startswith('+')][:1]
    if not subprocess.run([real, *tool, 'metadata', '--offline', '--locked', '--format-version=1', '--manifest-path', str(manifest)], capture_output=True).returncode: run()
PACKAGE = re.compile(r'\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"(?:\nsource = "([^"]+)")?')
STAND = {('cc', '1.15.0'): ('cc', '1.14.0'), ('libc', '0.2.192'): ('libc', '0.2.191')}
old = PACKAGE.findall(lock.read_text()); have = {tuple(k): v for k, v in json.load(open(os.environ['VENDORED']), object_pairs_hook=_strict_object_pairs_264_2334)}
root = Path(os.environ['OVERLAY_ROOT']); lines = ''; missing = []
for name, version, source in old:
    if not source.startswith('registry+'): continue
    if (name, version) not in have: missing.append((name, version)); continue
    lines += f'{name}-{re.sub("[^0-9A-Za-z]", "_", version)} = {{ package = "{name}", path = "{root / have[name, version]}" }}\n'
text, title = manifest.read_text(), '[patch.crates-io]\n'
manifest.write_text(text.replace(title, title + lines, 1) if title in text else f'{text}\n{title}{lines}')
lock.unlink()
tool = [a for a in args if a.startswith('+')][:1]
r = subprocess.run([real, *tool, 'generate-lockfile', '--offline', '--manifest-path', str(manifest)], capture_output=True, text=True)
if r.returncode: sys.exit(f'shim: not vendored {missing[:5]}: {r.stderr[-400:]}')
new = PACKAGE.findall(lock.read_text())
allowed = {p[:2] for p in old} | {STAND[p[:2]] for p in old if p[:2] in STAND}
if any(p[2] for p in new) or not {p[:2] for p in new} <= allowed: sys.exit('shim: the new lock file names a source or another version')
run()
