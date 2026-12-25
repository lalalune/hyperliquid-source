"""Build the four matched source packets in a scratch copy of the tree, two functions at their #115 source positions.

Only the packets and the files in MOVES are copied; src/ and the other packets are links, so every relative path of the
packets holds. The moves keep the text (see layout.py of the packet of the nine own windows). Nothing built is run.
"""
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
WI, ROOT = HERE.parent, HERE.parents[2]
sys.path.insert(0, str(WI / 'RE-006-i3911-transport-dec24-own-window-placement'))
import layout  # noqa: E402

BUCKETS, TRACKER = 'RE-012-i3911-rate-buckets-new-4784130', 'RE-012-i3911-rate-buckets-tracker-load-477dea0'
DRAIN, RECEIVE = 'RE-012-i3911-writer-drain', 'RE-012-i3911-b-blocking-recv'
CASES = {  # packet: (Cargo root in it, prefix of its objects, extra rustc arguments)
    BUCKETS: ('harness', 'rate_buckets_new_4784130-', []),
    TRACKER: ('harness', 'rate_buckets_tracker_477dea0-', []),
    DRAIN: ('', 'report_rows-', ['--bin', 'report-rows']),
    RECEIVE: ('', 'heap_poll-', ['--', '-Ccodegen-units=1']),
}
MOVES = {
    TRACKER: {('harness/base/src/file_mod_time_tracker.rs', 27, 83): ('base/src/file_mod_time_tracker.rs', {(51, 13): (119, 17)})},
    RECEIVE: {('net_utils/src/channel.rs', 59, 101): ('net_utils/src/channel.rs', {(75, 31): (117, 30)})},
}
EDITS = {  # the format template of #115; the compiled body stays the same
    BUCKETS: [('harness/src/main.rs', '"{}/file_mod_time_tracker/{}{}.json"', '"{}{}/file_mod_time_tracker/{}.json"')],
}


def build(name, folder, moves=None):
    """One clean build in the empty folder; returns the paths of the program's objects."""
    folder = Path(folder)
    items = folder / 'research/work-items'
    items.mkdir(parents=True)
    (folder / 'src').symlink_to(ROOT / 'src')
    for other in WI.glob('RE-012-*'):
        if other.name != name:
            (items / other.name).symlink_to(other)
    shutil.copytree(WI / name, items / name, ignore=shutil.ignore_patterns('target', '__pycache__'))
    for (which, first, last), (target, anchors) in (MOVES if moves is None else moves).get(name, {}).items():
        path = items / name / which
        lines = path.read_text().splitlines(keepends=True)
        out = path.parent / 'at115' / target
        out.parent.mkdir(parents=True)
        out.write_text(layout.moved(lines, first, last, anchors))
        lines[first - 1:last] = [f'include!("at115/{target}");\n'] + ['\n'] * (last - first)
        path.write_text(''.join(lines))
    for which, old, new in EDITS.get(name, []):
        path = items / name / which
        text = path.read_text()
        if text.count(old) != 1:
            raise ValueError(f'{name}: edit anchor in {which}')
        path.write_text(text.replace(old, new))
    root, prefix, extra = CASES[name]
    root = items / name / root
    if 'registry+' in (root / 'Cargo.lock').read_text():
        raise ValueError(f'{name}: registry source in Cargo.lock')
    home, out = folder / 'cargo-home', folder / 'target'
    home.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith('CARGO') and k not in ('RUSTFLAGS', 'RUSTC_WRAPPER')}
    env |= dict(CARGO_HOME=str(home), CARGO_TARGET_DIR=str(out), CARGO_INCREMENTAL='0', RUSTFLAGS='-Csave-temps -Awarnings',
                CARGO_BUILD_JOBS=os.environ.get('PLACEMENT_JOBS', '2'))
    done = subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', *extra], cwd=root, env=env,
                          capture_output=True, text=True)
    if done.returncode:
        raise ValueError(f'{name}: cargo failed\n{done.stderr[-3000:]}')
    return [p for p in sorted((out / 'release/deps').glob(prefix + '*.o')) if 'no-opt' not in p.name and native(p)]


def native(path):
    """Whether the file is an ELF relocatable object; save-temps leaves bitcode under the same names."""
    with path.open('rb') as file:
        head = file.read(18)
    return head[:4] == b'\x7fELF' and head[16:18] == b'\x01\x00'
