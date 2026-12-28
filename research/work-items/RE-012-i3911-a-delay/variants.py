"""Rebuild 0x47744e0 with other DelayReport::serialize bodies and report sizes.

Static only: compiles our own Rust and compares with the #115 bytes; never runs the node.
Usage: python3 research/work-items/RE-012-i3911-a-delay/variants.py WORKDIR
"""
from pathlib import Path
import os
import runpy
import subprocess
import sys

HERE = Path(__file__).resolve().parent
LINE = 'serializer.collect_map(entries.map(|(key, value)| (key.as_str(), value)))'
VARIANTS = {
    'collect_map_mapped (pinned delay_report.rs)': LINE,
    'collect_seq_mapped (src/ since 043376195c)': LINE.replace('collect_map', 'collect_seq'),
    'collect_seq_raw': 'serializer.collect_seq(entries)',
}


def main(work):
    work = Path(work).resolve()
    subprocess.run(['cargo', '+1.95.0', 'build', '--locked', '--offline', '--release',
                    '--manifest-path', str(HERE / 'Cargo.toml'), '--target-dir', str(work / 'locked')],
                   env=dict(os.environ, RUSTFLAGS='-Csave-temps'), check=True)
    build = runpy.run_path(str(HERE / 'build.py'))['build']
    sys.path.insert(0, str(HERE))
    import verify_delay as v
    recorded = (HERE / 'rebuilt.hex').read_text(encoding="utf-8").strip()
    pinned = (HERE / 'delay_report.rs').read_text(encoding="utf-8")
    assert pinned.count(LINE) == 1
    for i, (name, line) in enumerate(VARIANTS.items()):
        out = work / ('variant%d' % i)
        build(work, out, source=pinned.replace(LINE, line))
        body = v.root(v.Probe(out))[3]
        print(name, '| bytes', len(body), '(native 791) |',
              'equal to rebuilt.hex' if body.hex() == recorded else 'differs from rebuilt.hex')


if __name__ == '__main__':
    main(sys.argv[1])
