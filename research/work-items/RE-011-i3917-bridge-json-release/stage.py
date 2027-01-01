#!/usr/bin/env python3
"""stage.py MANIFEST TREE: a copy of a harness of this repository that uses the published serde_json 1.0.152 instead of the release it pins.

TREE becomes a tree of links to this repository in which only the workspace of MANIFEST and the packages of this repository that it reaches by path
(not the vendored libraries) are real folders. In their Cargo.toml files the version and the path of serde_json change, nothing else; no source file does.
A harness that takes serde_json from crates.io gets the same vendored copy through [patch.crates-io].

stage.py MANIFEST TREE FILE: a copy with the release unchanged and one more function at the end of FILE. The compiler pads the last unwind record of an
object to 8 bytes and the others to 4. The extra function takes the last place, so the record of the function in question is written as in #115."""
import re
import shutil
import sys
import tomllib
from pathlib import Path

ROOT = next(p for p in Path(__file__).resolve().parents if (p / 'research/byte-windows.json').is_file())
NEW = 'src/global-constants/vendor/serde_json-1.0.152'
OLD = re.compile(r'1\.0\.(120|140|154|157)')


def path_dependencies(doc):
    for key, value in doc.items():
        if isinstance(value, dict):
            if isinstance(value.get('path'), str) and key not in ('lib', 'bin'):
                yield value['path']
            yield from path_dependencies(value)


def packages(manifest):
    """The folder of the manifest and every folder outside vendor/ that it reaches by path."""
    todo, found = [manifest.parent], []
    while todo:
        folder = todo.pop()
        if folder in found:
            continue
        found.append(folder)
        doc = tomllib.loads((folder / 'Cargo.toml').read_text())
        for member in doc.get('workspace', {}).get('members', ()):
            todo.append(folder / member)
        for to in path_dependencies(doc):
            to = (folder / to).resolve()
            if '/vendor/' not in str(to):
                todo.append(to)
    return found


def link_tree(tree, inner):
    """Make tree/inner a real folder chain whose other entries are links to this repository."""
    at, real = tree, ROOT
    for part in ['', *inner.parts]:
        at, real = at / part, real / part
        if at.is_symlink():
            at.unlink()
        if not at.exists():
            at.mkdir(parents=True)
            for x in real.iterdir():
                if x.name not in ('.git', 'target', '__pycache__'):
                    (at / x.name).symlink_to(x)


def edit(text, up):
    """The same Cargo.toml with serde_json 1.0.152."""
    out = []
    for line in text.splitlines():
        if re.match(r'serde_json\s*=', line):
            line = re.sub(r'path = "[^"]*serde_json-[^"]*"', 'path = "%s%s"' % (up, NEW), line)
            line = OLD.sub('1.0.152', line)
        out.append(line)
    text = '\n'.join(out) + '\n'
    return text


TAIL = '''
/// Takes the last place in the object; see stage.py.
#[used]
static ZZ_LAST: fn(u64) -> u64 = zz_last;
#[inline(never)]
fn zz_last(x: u64) -> u64 {
    x.rotate_left(7) ^ 0x5a
}
'''


def stage(manifest, tree, tail=None):
    manifest = manifest.resolve()
    folders = packages(manifest)
    for folder in sorted(folders, key=lambda f: (len(f.parts), str(f))):
        inner = folder.relative_to(ROOT)
        link_tree(tree, inner)
        at, up = tree / inner, '../' * len(inner.parts)
        toml = at / 'Cargo.toml'
        if tail:
            file = tree / tail
            link_tree(tree, Path(tail).parent)
            if file.is_symlink():
                body = file.read_text()
                file.unlink()
                file.write_text(body + TAIL)
            continue
        text = edit((folder / 'Cargo.toml').read_text(), up)
        if folder == manifest.parent:
            if not re.search(r'^serde_json\s*=\s*\{\s*path', text, re.M):   # taken from crates.io
                extra = 'serde_json = { path = "%s%s" }\nzmij = { path = "%ssrc/node-runtime/vendor/zmij-1.0.23" }\n' % (up, NEW, up)
                for name in ('serde-1.0.229', 'serde_core-1.0.229', 'serde_derive-1.0.229'):
                    if not re.search(r'^%s\s*=\s*\{\s*path' % name.split('-')[0], text, re.M):
                        extra += '%s = { path = "%ssrc/node-runtime/vendor/%s" }\n' % (name.split('-')[0], up, name)
                text = text.replace('[patch.crates-io]\n', '[patch.crates-io]\n' + extra) if '[patch.crates-io]' in text else text + '\n[patch.crates-io]\n' + extra
            if '[workspace' not in text:
                text += '\n[workspace]\n'
            lock = at / 'Cargo.lock'
            if lock.is_symlink():
                body = lock.read_text()
                lock.unlink()
                # let cargo choose serde_json again; every other package stays at the version of the committed lock file
                blocks = [b for b in body.split('[[package]]') if '\nname = "serde_json"\n' not in b]
                lock.write_text('[[package]]'.join(blocks))
        toml.unlink()
        toml.write_text(text)
    return tree / manifest.relative_to(ROOT)


if __name__ == '__main__':
    print(stage(Path(sys.argv[1]), Path(sys.argv[2]).resolve(), *sys.argv[3:]))
