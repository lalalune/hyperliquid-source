"""Stage the harness: the one of RE-001-node115-state-json-readers with the source facts of this packet added."""
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / 'RE-001-node115-state-json-readers/harness'

EDITS = [
    # Field names read from the field visitor 0x1d6d330: each short name has a long alias.
    ('pub struct HashHardQuorum<H> { pub h: H, pub a: L1Map<H160, Signature>, pub b: L1Map<CValidator, Signature> }',
     '''pub struct HashHardQuorum<H> {
    #[serde(alias = "l1_hash")] pub h: H, #[serde(alias = "hot_user_to_signature")] pub a: L1Map<H160, Signature>,
    #[serde(alias = "hard_voter_to_signature")] pub b: L1Map<CValidator, Signature>,
}'''),
    # Vote values named by 0x289ae20 (`DestinationAndUsd`, `destination`) and 0x289b1a0 (`UserAndUsd`, `user`).
    ('pub mod small;\n', '''#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct UserAndUsd { pub user: H160, pub usd: u64 }
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct DestinationAndUsd { pub destination: H160, pub usd: u64 }
#[derive(De)] pub struct TrackersC {
    pub one: VoteTracker<HardQuorum, Hash32, UserAndUsd, Validator, CValidator, Signature>,
    pub two: VoteTracker<HardQuorum, Hash32, DestinationAndUsd, Validator, CValidator, Signature>,
}

pub mod small;
'''),
    # A second user of the by-value iterator of a map: rustc then inlines BTreeMap::drop and calls IntoIter::drop.
    ('/// Iterate a set by value.\n#[inline(never)]', '''/// Hand a map's rows on as a list.
#[inline(never)]
fn rows<K, V>(m: std::collections::BTreeMap<K, V>) { std::hint::black_box(m.into_iter().collect::<Vec<_>>()); }
/// Iterate a set by value.
#[inline(never)]'''),
    ('    use_it::<TrackersB>(b);\n', '''    use_it::<TrackersB>(b);
    use_it::<TrackersC>(b);
    if cfg!(not(feature = "second")) {
        rows::<u64, UniqueKeyState<AbciDigest, CValidator, Validator, Signature>>(std::hint::black_box(Default::default()));
        rows::<u64, UniqueKeyState<L1Hash, CValidator, Validator, Signature>>(std::hint::black_box(Default::default()));
    }
    walk::<u64, HeightTime>(std::hint::black_box(Default::default()));
'''),
]


def stage(out):
    """Copy the base harness to OUT, make its vendored paths absolute and apply the edits."""
    out = Path(out)
    shutil.rmtree(out, ignore_errors=True)
    shutil.copytree(BASE, out)
    top = out / 'Cargo.toml'
    text = top.read_text()
    text = text.replace('"../../../../', f'"{ROOT}/').replace('"../../', f'"{BASE.parents[1]}/')
    top.write_text(text)
    lib = out / 'l/src/lib.rs'
    text = lib.read_text()
    for old, new in EDITS:
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    lib.write_text(text)
    return top
