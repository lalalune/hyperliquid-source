"""Stage the harness: the one of RE-008-fam-a-order-decoders/state with the source facts of this packet added."""
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT / 'research/work-items/RE-008-fam-a-order-decoders/state'

EDITS = {
    'l/Cargo.toml': [('exchange = []\n', 'exchange = []\nqueue = []\nplain = []\n')],
    'b/Cargo.toml': [('[features]\n', '[features]\nqueue = ["fam_a_decode/queue"]\nplain = ["fam_a_decode/plain"]\n')],
    # #115 gives the clock read at 0x1e664d4 a landing pad (0x1e6842b), so the callee can unwind: a time before
    # 1970 is an error, not zero.
    'l/src/misc.rs': [
        ('/// Milliseconds since 1970; earlier times count as zero.', '/// Milliseconds since 1970; earlier times are an error.'),
        ('std::hint::black_box(((days * 86_400 + secs as i64) * 1_000 + (nanos / 1_000_000) as i64).max(0) as u64)',
         'u64::try_from(std::hint::black_box((days * 86_400 + secs as i64) * 1_000 + (nanos / 1_000_000) as i64)).unwrap()')],
    # The empty map is `IndexMap::default()`: 0x40e1cb6 stores the entry length before the capacity.
    'l/src/exch.rs': [('SeqMap(IndexMap::with_hasher(S::default()))', 'SeqMap(IndexMap::default())')],
    'l/src/lib.rs': [
        ('#[cfg(any(feature = "sizes", feature = "exchange"))] pub mod misc;',
         '#[cfg(any(feature = "sizes", feature = "exchange", feature = "queue"))] pub mod misc;'),
        ('''#[inline(never)]
pub fn exercise_all(''', '''/// Hand a map's rows on as a list.
#[cfg(feature = "queue")]
#[inline(never)]
fn rows<K, V>(m: std::collections::BTreeMap<K, V>) { std::hint::black_box(m.into_iter().collect::<Vec<_>>()); }
/// The two roots and the by-value uses of their maps. A second consumer of a map type decides whether its drop is
/// inlined in the reader (0x1e66ab6, 0x1e66b56) or keeps `IntoIter::drop` out of line (0x40dfebd).
#[cfg(feature = "queue")]
fn queue(b: &[u8]) {
    contexts::<misc::ExchangeMisc>(b);
    contexts::<oracle_hip3::OutcomeTracker>(b);
    #[cfg(not(feature = "plain"))]
    {
        walk::<User, (usize, misc::UtaKind)>(std::hint::black_box(Default::default()));
        walk::<CValidator, misc::PublisherVisorVersionReport>(std::hint::black_box(Default::default()));
        walk_set::<User>(std::hint::black_box(Default::default()));
        rows::<votes::TemplateId, oracle_hip3::Template>(std::hint::black_box(Default::default()));
        rows::<User, oracle_hip3::OutcomeDeployerState>(std::hint::black_box(Default::default()));
    }
}
#[inline(never)]
pub fn exercise_all('''),
        ('    #[cfg(feature = "book")] book::run(b);\n', '    #[cfg(feature = "queue")] queue(b);\n    #[cfg(feature = "book")] book::run(b);\n'),
    ],
}


def stage(out):
    """Copy the base harness to OUT, make its vendored paths absolute and apply the edits."""
    out = Path(out)
    shutil.rmtree(out, ignore_errors=True)
    shutil.copytree(BASE, out)
    top = out / 'Cargo.toml'
    top.write_text(top.read_text().replace('"../../../../', f'"{ROOT}/').replace('"../../', f'"{BASE.parents[1]}/'))
    for name, edits in EDITS.items():
        path = out / name
        text = path.read_text()
        for old, new in edits:
            assert text.count(old) == 1, (name, old, text.count(old))
            text = text.replace(old, new)
        path.write_text(text)
    return top
