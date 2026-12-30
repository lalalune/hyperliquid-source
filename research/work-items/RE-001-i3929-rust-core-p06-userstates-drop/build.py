"""build.py WORK [--without-pin]: copy the RE-008 state harness to WORK, apply the two edits of this packet, build it offline with rustc 1.95.0.

Edit 1 (ORDER): fields in #115 declaration order.
  UserStates: the visitor names user_to_state, users_with_positions, check_all_users_for_liquidatables, asset_to_oi_szi,
  open_order_tracker, ar (string run at 0x7951bb); RE-008 had open_order_tracker before asset_to_oi_szi.
  Oracle: the field-name matcher at 0x2d132e2 returns pxs2=0, err_dur_guard=1, ror=2, msoe=3, lmpe=4, psro=5, pmpo=6,
  pmep=7, mpcg=8; RE-008 had lmpe before msoe and psro after pmep.
Edit 2 (PINS): take the address of <btree_map::IntoIter<K, V> as Iterator>::next for the maps of both records, so that
  dying_next stays a shared out-of-line function and BTreeMap::drop is inlined into the record drops, as in #115.
--without-pin skips edit 2 (negative control).
The post-ThinLTO objects are WORK/target/x86_64-unknown-linux-gnu/release/deps/*.rcgu.o.rcgu.o. Nothing is linked.
"""
import os, shutil, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
SRC = ROOT / 'research/work-items/RE-008-alt-state-type-decoders/harness/state'
ORDER = dict()
ORDER['l/src/trackers.rs'] = ['UserStates', 'user_to_state', 'users_with_positions', 'check_all_users_for_liquidatables',
                              'asset_to_oi_szi', 'open_order_tracker', 'ar']
ORDER['l/src/oracle_hip3.rs'] = ['Oracle', 'pxs2', 'err_dur_guard', 'ror', 'msoe', 'lmpe', 'psro', 'pmpo', 'pmep', 'mpcg']
RUN = 'pub fn run(b: &[u8]) {\n'
PINS = {
    'l/src/trackers.rs': [('exch::Perp', 'Szi')],
    'l/src/oracle_hip3.rs': [('exch::Perp', 'PxEmaTracker'), ('exch::Perp', 'small::DeterministicEma'), ('exch::Perp', 'Px'),
                             ('exch::Perp', 'exch::Spot'), ('ReferenceOracleKey', 'small::ErrDurGuard')],
}


def pin_lines(pairs):
    return ''.join(f'    std::hint::black_box(<std::collections::btree_map::IntoIter<{k}, {v}> as Iterator>::next as *const ());\n' for k, v in pairs)


def reorder(text, struct, order):
    """Put the fields of pub struct NAME in the given order; attribute lines move with the field below them."""
    head = 'pub struct ' + struct + ' ' + chr(123) + chr(10)
    assert text.count(head) == 1, struct
    i = text.index(head) + len(head)
    j = text.index(chr(10) + chr(125) + chr(10), i) + 1
    fields, attrs = dict(), []
    for line in text[i:j].splitlines(keepends=True):
        attrs.append(line)
        if line.strip().startswith('pub '):
            fields[line.split(':')[0].split()[-1]] = ''.join(attrs)
            attrs = []
    assert not attrs and sorted(fields) == sorted(order), struct
    return text[:i] + ''.join(fields[f] for f in order) + text[j:]


def prepare(work, pin=True):
    dst = work / 'state'
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(SRC, dst, ignore=shutil.ignore_patterns('target'))
    toml = dst / 'Cargo.toml'
    toml.write_text(toml.read_text(encoding="utf-8").replace('../../../../../', str(ROOT) + '/'), encoding="utf-8")
    for name in ORDER:
        p = dst / name
        p.write_text(reorder(p.read_text(encoding="utf-8"), ORDER[name][0], ORDER[name][1:]), encoding="utf-8")
    for name, pairs in PINS.items() if pin else ():
        p = dst / name
        s = p.read_text(encoding="utf-8")
        assert s.count(RUN) == 1, name
        p.write_text(s.replace(RUN, RUN + pin_lines(pairs)), encoding="utf-8")
    return dst


def main():
    work = Path(sys.argv[1]).resolve()
    pin = '--without-pin' not in sys.argv[2:]
    work.mkdir(parents=True, exist_ok=True)
    dst = prepare(work, pin)
    env = dict(os.environ, CARGO_TARGET_DIR=str(work / 'target'), CARGO_PROFILE_RELEASE_CODEGEN_UNITS='16',
               RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0 -C linker=true')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--target', 'x86_64-unknown-linux-gnu',
                    '--features', 'full'], cwd=dst, env=env, check=True)
    print(work / 'target/x86_64-unknown-linux-gnu/release/deps')


if __name__ == '__main__':
    main()
