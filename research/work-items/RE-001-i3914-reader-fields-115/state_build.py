"""RE-001 #3914. Isolate the Serde name in three builds of the same state readers."""
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
B = runpy.run_path(str(HERE/'tracker_build.py'))
BASE = 'RE-001-node115-state-json-readers/harness'
EDITS = runpy.run_path(str(HERE.parent/'RE-009-node115-abci-tracker-json/harness.py'))['EDITS']


def replace(file, edits):
    text = file.read_text()
    for old, new in edits:
        if text.count(old) != 1:
            raise ValueError(old)
        text = text.replace(old, new)
    file.write_text(text)


def prepare(folder, tag):
    control = tag == 'p05walk'
    base = 'RE-001-node115-vendored-p05-json-access/harness' if control else BASE
    dest = B['stage'](folder, tag, harness=base)
    edits = list(EDITS)
    if tag == 'abcr':
        name = 'pub struct VoteTrackerInner<'
        edits.append((name, '#[serde(rename = "RawSignatureTracker")] '+name))
    if not control:
        replace(dest/'l/src/lib.rs', edits)
    if tag in ('named', 'walk', 'noinline', 'reference', 'second'):
        src = dest/'l/src/lib.rs'
        text = src.read_text()
        if text.count('VoteTrackerInner') != 5:
            raise ValueError('tracker name')
        src.write_text(text.replace('VoteTrackerInner', 'RawSignatureTracker'))
        replace(dest/'l/src/bridge.rs', [('VoteTrackerInner', 'RawSignatureTracker')])
    if tag in ('walk', 'noinline', 'reference', 'second'):
        anchor = '    walk::<Validator, Signature>'
        rows = ''.join(f'    walk::<{ty}, ValueState<CValidator, Validator, Signature>>'
                       '(std::hint::black_box(Default::default()));\n' for ty in ('AbciDigest', 'L1Hash'))
        replace(src, [(anchor, rows+anchor)])
    if tag in ('noinline', 'reference', 'second'):
        prefix = '            fn visit_'
        suffix = "<'de>>(self, mut a: A) -> Result<L1Map"
        visitors = [prefix+kind+suffix for kind in ('seq<A: SeqAccess', 'map<A: MapAccess')]
        old = """            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("a map") }"""
        replace(src, [(v, '            #[inline(never)]\n'+v) for v in visitors] +
                [(old, old.replace('"a map"', '"a map or a sequence of tuples"'))])
    if tag in ('reference', 'second'):
        anchor = 'pub fn exercise_all(b: &[u8]) {'
        keep = '    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));'
        replace(src, [(anchor, anchor+'\n'+keep)])
    if tag == 'second':
        # Give both visitor methods a second use as in the small-map probe.
        text = src.read_text().replace('            #[inline(never)]\n            fn visit_', '            fn visit_')
        start = text.index("impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Deserialize<'de> for L1Map")
        visitor = text.index('        struct Rows<K, V>', start)
        end = text.index('        if d.is_human_readable()', visitor)
        extra = (HERE/'key_rows.rs').read_text()
        text = text[:start]+text[visitor:end]+extra+text[start:visitor]+text[end:]
        for ty in ('AbciDigest', 'L1Hash'):
            for shape in (f'u64, UniqueKeyState<{ty}, CValidator, Validator, Signature>',
                          f'{ty}, ValueState<CValidator, Validator, Signature>'):
                text = text.replace(anchor, anchor+f'\n    std::hint::black_box(read_rows::<Rows<{shape}>> as *const ());')
        src.write_text(text)
    replace(dest/'Cargo.toml', [(str(B['VENDOR']/'memchr-2.8.3'), str(B['JSON'].parent/'memchr-2.8.2'))])
    entry = 'name = "memchr"\nversion = "2.8.3"'
    replace(dest/'Cargo.lock', [(entry, entry.replace('2.8.3', '2.8.2'))])
    return dest


if __name__ == '__main__':
    folder = Path(sys.argv[1]).resolve()
    folder.mkdir(exist_ok=True)
    for tag in sys.argv[2:] or ('abcj', 'abcr', 'named'):
        B['build'](folder, tag, prepare=prepare)
