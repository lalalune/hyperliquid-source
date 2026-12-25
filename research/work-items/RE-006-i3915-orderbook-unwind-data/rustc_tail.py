#!/usr/bin/env python3
"""Stands in for rustc like rustc_shim.py of RE-002-i11364-unwind-sweep-w3, then builds the same crate root once more
with two more functions at the end of every source file, one of them generic.

LLVM pads the last FDE of an object to 8 bytes and every other FDE to 4, so the function that a packet's source
defines last in a codegen unit can have four padding bytes that the node does not have. An added function takes that
place. Source files are changed for the second build only, inside the sweep's throwaway overlay.
"""
import os
from pathlib import Path
import re
import subprocess
import sys

TAIL = '''
#[inline(never)]
fn zz_hltail_generic<T: From<u64>>(v: &mut Vec<T>) {
    v.push(T::from(1));
}
#[unsafe(export_name = "zz_hltail_%d")]
pub fn zz_hltail(v: &mut Vec<u64>) {
    zz_hltail_generic(v);
}
'''
MOD = re.compile(r'(?:#\[path\s*=\s*"([^"]+)"\]\s*)?^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;', re.M)


def files(path, folder, seen):
    """The crate root and the files of its modules."""
    if path in seen or not path.is_file():
        return seen
    seen.append(path)
    for given, name in MOD.findall(path.read_text()):
        for child in ([path.parent / given] if given else [folder / f'{name}.rs', folder / name / 'mod.rs']):
            files(child, child.parent if given or child.name == 'mod.rs' else folder / name, seen)
    return seen


args, shim = sys.argv[1:], os.environ['SWEEP_SHIM']
first = subprocess.run([sys.executable, shim, *args]).returncode
roots = [i for i, a in enumerate(args) if a.endswith('.rs') and args[i - 1] not in ('-o', '--out-dir')]
if first == 0 and roots and '/registry/' not in args[roots[0]] and not any(a.startswith('--print') for a in args):
    root = Path(args[roots[0]])
    again, old = list(args), {p: p.read_text() for p in files(root, root.parent, [])}
    out = Path(os.environ['TMPDIR']) / f'tail-{os.getpid()}'
    out.mkdir()
    for i, a in enumerate(args[:-1]):
        if a == '-o':
            again[i + 1] = str(out / Path(args[i + 1]).name)
        if a == '--out-dir':
            again[i + 1] = str(out)
    if '-o' not in args and '--out-dir' not in args:
        again += ['--out-dir', str(out)]
    try:
        for number, (path, text) in enumerate(old.items()):
            path.write_text(text + TAIL % number)
        subprocess.run([sys.executable, shim, *again])
    finally:
        for path, text in old.items():
            path.write_text(text)
sys.exit(first)
