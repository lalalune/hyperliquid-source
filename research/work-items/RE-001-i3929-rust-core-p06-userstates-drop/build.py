"""build.py WORK [--without-pin]: copy the RE-008 state harness to WORK, apply the two edits of this packet, build it offline with rustc 1.95.0.

Edit 1: UserStates fields in #115 wire order. The #115 visitor names the fields user_to_state, users_with_positions,
check_all_users_for_liquidatables, asset_to_oi_szi, open_order_tracker, ar (string run at 0x7951bb); RE-008 had
open_order_tracker before asset_to_oi_szi.
Edit 2: take the address of <btree_map::IntoIter<Perp, Szi> as Iterator>::next, so that dying_next stays a shared
out-of-line function and BTreeMap<Perp, Szi>::drop is inlined into the UserStates drop, as in #115.
--without-pin skips edit 2 (negative control).
The post-ThinLTO objects are WORK/target/x86_64-unknown-linux-gnu/release/deps/*.rcgu.o.rcgu.o. Nothing is linked.
"""
import os, shutil, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
SRC = ROOT / 'research/work-items/RE-008-alt-state-type-decoders/harness/state'
SWAP = ('    pub open_order_tracker: book::OpenOrderTracker,\n', '    pub asset_to_oi_szi: L1Map<exch::Perp, Szi>,\n')
RUN = 'pub fn run(b: &[u8]) {\n'
PIN = '    std::hint::black_box(<std::collections::btree_map::IntoIter<exch::Perp, Szi> as Iterator>::next as *const ());\n'


def prepare(work, pin=True):
    dst = work / 'state'
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(SRC, dst, ignore=shutil.ignore_patterns('target'))
    toml = dst / 'Cargo.toml'
    toml.write_text(toml.read_text().replace('../../../../../', str(ROOT) + '/'))
    p = dst / 'l/src/trackers.rs'
    s = p.read_text()
    a, b = SWAP
    i, j = s.index(a), s.index(b)
    assert s.count(a) == 1 and s.count(b) == 1 and i < j and s.count(RUN) == 1
    s = s[:i] + b + s[i + len(a):j] + a + s[j + len(b):]
    if pin:
        s = s.replace(RUN, RUN + PIN)
    p.write_text(s)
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
