"""Stage the harness: the one of RE-004-node115-token-info-decoders with `bole.rs` and the edits below."""
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT / 'research/work-items/RE-004-node115-token-info-decoders/harness'

OLD_EPOCH = '    fn default() -> Self { DateTime { date: std::num::NonZeroI32::new(1970 << 13 | 1 << 4 | 0xa).unwrap(), nanos: 0, secs: 0 } }\n'
USER_STATE = '#[derive(De)] #[serde(rename = "UserState")] pub struct BoleUserState { '
TOKENS = '#[serde(rename = "t", alias = "token_to_state")] pub token_to_state: L1Map<BoleToken, LegMap<UserTokenLegState>>'
COUNTER = '#[serde(default)] pub o: BucketCounter'
FEATURES = ('bole', 'derived', 'wide', 'inline_epoch')

EDITS = {
    'l/Cargo.toml': [('[features]\n', '[features]\n' + ''.join(f'{f} = []\n' for f in FEATURES))],
    'b/Cargo.toml': [('[features]\n', '[features]\n' + ''.join(f'{f} = ["family_b/{f}"]\n' for f in FEATURES))],
    # The reads are instantiated in the binary crate, so plain functions of the library are not in their unit.
    'b/src/main.rs': [('family_b::exercise_all(', 'family_b::exercise_all::<0>(')],
    # As in RE-009-node115-abci-exchange-misc-json: a time before 1970 is an error, not zero.
    'l/src/misc.rs': [
        ('std::hint::black_box(((days * 86_400 + secs as i64) * 1_000 + (nanos / 1_000_000) as i64).max(0) as u64)',
         'u64::try_from(std::hint::black_box((days * 86_400 + secs as i64) * 1_000 + (nanos / 1_000_000) as i64)).unwrap()')],
    # 0x4093ea0 reads the counter as element 0 and the map as element 1.
    'l/src/book.rs': [(USER_STATE + TOKENS + ', ' + COUNTER, USER_STATE + COUNTER + ', ' + TOKENS)],
    'l/src/lib.rs': [
        ('impl Default for DateTime {\n' + OLD_EPOCH,
         'impl DateTime { pub const EPOCH: Self = DateTime { date: std::num::NonZeroI32::new(1970 << 13 | 1 << 4 | 0xa).unwrap(), nanos: 0, secs: 0 }; }\n'
         'impl Default for DateTime {\n    #[cfg(feature = "inline_epoch")]\n' + OLD_EPOCH
         + '    #[cfg(not(feature = "inline_epoch"))]\n    fn default() -> Self { Self::EPOCH }\n'),
        ('pub fn keep_drop_band()', 'pub fn keep_drop_band<const Z: usize>()'),
        ('pub fn keep_ignore_band(', 'pub fn keep_ignore_band<const Z: usize>('),
        ('pub fn keep_errors_band(', 'pub fn keep_errors_band<const Z: usize>('),
        ('#[inline(never)]\npub fn exercise_all(', '#[cfg(feature = "bole")] pub mod bole;\n#[inline(never)]\npub fn exercise_all<const Z: usize>('),
        ('[keep_drop_band as *const (), keep_ignore_band as *const (), keep_errors_band as *const ()]);\n',
         '[keep_drop_band::<Z> as *const (), keep_ignore_band::<Z> as *const (), keep_errors_band::<Z> as *const ()]);\n'
         '    #[cfg(feature = "bole")] { bole::run::<Z>(b); return; }\n'),
    ],
}


def stage(out):
    """Copy the base harness to OUT, make its vendored paths absolute, add bole.rs and apply the edits."""
    out = Path(out)
    shutil.rmtree(out, ignore_errors=True)
    shutil.copytree(BASE, out)
    shutil.copy(HERE / 'bole.rs', out / 'l/src/bole.rs')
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
