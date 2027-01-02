"""Construct private copies of the repository's archive and table probes."""
from pathlib import Path
import shutil
import subprocess
import sys

W = Path('research/work-items')
RE = 'RE-009-i3910-'
ARCHIVE = W / (RE + 'archive-scan')
MATCH = W / (RE + 'archive-scan-match')
ROW_LINK = W / (RE + 'row-link')
HERE = Path(__file__).resolve().parent


def change(text, old, new, n=1):
    if text.count(old) != n:
        raise ValueError(f'unexpected source for {old}')
    return text.replace(old, new)


def archive(out):
    # RE-009-i3910-archive-scan-match/rebuild.sh, ending before the build.
    tree = out / 'tree'
    tree.mkdir()
    for root, omit in [('src', 'node115-db'), ('src/node115-db', 'archive-block')]:
        (tree / root).mkdir()
        for path in Path(root).iterdir():
            if path.name != omit:
                (tree / path).symlink_to(path.absolute())
    source = Path('src/node115-db/archive-block')
    private = tree / source
    private.mkdir()
    for path in [source / 'Cargo.toml', source / 'Cargo.lock', *sorted(source.glob('*.rs'))]:
        shutil.copyfile(path, private / path.name)
    shutil.copytree(source / 'tests', private / 'tests')
    (tree / ARCHIVE).mkdir(parents=True)
    for name in ['Cargo.toml', 'Cargo.lock', 'probe.rs']:
        shutil.copyfile(ARCHIVE / name, tree / ARCHIVE / name)
    for patch in [W / 'RE-009-node115-point-reader-shape/point-match.patch', MATCH / 'scan.patch']:
        subprocess.run(['patch', '--batch', '--fuzz=0', '-d', tree, '-p1'], input=patch.read_bytes(), check=True)
    shutil.copyfile(MATCH / 'scan.rs', private / 'scan.rs')
    main = tree / ARCHIVE / 'probe.rs'
    reader = private / 'reader.rs'
    # Keep the two methods in the scanner's compilation unit. Expose the
    # Vec length bound as in src/node115-db/src/block_reader/table.rs.
    text = change(reader.read_text(), 'keys::Prefix', 'Prefix', 2)
    text = change(text, 'mod keys {\n', '')
    text = text.rstrip()
    if not text.endswith('}'):
        raise ValueError('prefix module')
    text = text[:-1] + '\n'
    text = change(text, '[self.0.clone(), Vec::new()].concat()',
                  'let length = self.0.len();\n            debug_assert!(length <= isize::MAX as usize);\n'
                  '            [self.0.clone(), Vec::new()].concat()')
    probe = change(main.read_text(), 'fn main() {',
                   'fn main() {\n    black_box(black_box(&[] as &[Vec<u8>]).concat());')
    # Retain the map, transaction, pair and projection uses of the row-link probe.
    extra = (ROW_LINK / 'probe.rs').read_text()
    extra = change(extra[extra.index('pub mod pairs'):], 'fn main() {\n    functions::retain();\n}', '')
    text += '\n' + extra.replace('node115_archive_block::', 'crate::')
    probe = change(probe, 'fn main() {', 'fn main() {\n    node115_archive_block::reader::functions::retain();')
    reader.write_text(text)
    main.write_text(probe)


def tracker(out):
    src = W / (RE + 'table-entry-count')
    out.mkdir()
    shutil.copyfile(src / 'count.rs', out / 'count.rs')
    shutil.copyfile('src/node115-base/src/build_mode.rs', out / 'build_mode.rs')
    text = (src / 'table.rs').read_text().split('/// Stand-in', 1)[0]
    (out / 'table.rs').write_text(change(text, ', sync::LazyLock', '') + '''#[allow(dead_code)]
mod build_mode;
pub fn startup_word() -> &'static str {
    build_mode::cached_arguments()
}
''')


def slot(out, reserve=True, wide=True):
    # Same tuple as RE-009-i3923-abci-slot-row-drop. Keep the ordinary Error
    # ownership from that probe in the combined RE-009-i3910-slot-scan-match.
    src = W / (RE + 'slot-scan-match')
    out.mkdir()
    text = change((src / 'main.rs').read_text(), 'use std::mem::ManuallyDrop;', '')
    text = change(text, 'Error, Holder, SlotKey', 'Error, SlotKey')
    text = change(text, 'Result<V, Holder>', 'Result<V, Error>', 2)
    text = change(text, 'Holder(ManuallyDrop::new(Error::Owned4(', 'Error::Owned4(')
    text = change(text, '.into_bytes(),\n        )))', '.into_bytes(),\n        )')
    error = (src / 'rowerror.rs').read_text().split('#[inline(never)]', 1)[0]
    rows = (W / 'RE-009-i3923-abci-slot-row-drop/rows.rs').read_text()
    if reserve:
        rows += 'pub fn reserve(rows: &mut Vec<Row>, count: usize) { rows.reserve(count) }\n'
    if wide:
        rows += '''#[repr(align(32))]
pub struct Aligned(pub [u8; 32]);
#[inline(never)]
pub fn append_aligned(data: &mut Vec<Aligned>, value: Aligned) {
    data.push(value);
}
'''
        text = change(text, 'fn main() {', 'fn main() {\n    black_box(rows18::append_aligned as '
                      'fn(&mut Vec<rows18::Aligned>, rows18::Aligned));')
    if reserve and wide:
        text = change(text, 'fn main() {', 'fn main() {\n    black_box(rows18::reserve as *const ());')
    (out / 'main.rs').write_text(change(text, 'fn main() {', '#[no_mangle]\nfn main() {'))
    (out / 'rowerror.rs').write_text(error)
    (out / 'rows.rs').write_text(rows)


if __name__ == '__main__':
    root = Path(sys.argv[1])
    archive(root)
    tracker(root / 'entries')
    slot(root / 'tuple')
    slot(root / 'no-reserve', reserve=False)
    slot(root / 'no-wide', wide=False)
