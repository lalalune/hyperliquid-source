"""Compile the MIT order writers and hybrid map independently in two clean trees."""
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path.cwd()
SOURCE = ROOT / 'research/work-items/RE-004-node115-order-record-writers/harness'
MAP = Path(__file__).with_name('map.rs')


def probe():
    s = (SOURCE/'l/src/lib.rs').read_text(encoding="utf-8")
    pos = s.index('    let mut s = rmp_serde::Serializer::new')
    s = s[:pos] + """    let mut plain = rmp_serde::Serializer::new(Vec::new());
    let _ = std::hint::black_box(v.serialize(&mut plain));
    std::hint::black_box(plain.into_inner());
""" + s[pos:]
    s = s.replace('    write_all(&orders, w);', """    write_all(&orders, w);
    let m: L1Map<Oid, TriggerOrder<M>> = std::hint::black_box(L1Map::Small(VecDeque::new()));
    write_all(&m, w);
    std::hint::black_box(<(&Oid, &TriggerOrder<M>) as Serialize>::serialize::<
        &mut rmp_serde::Serializer<Vec<u8>>> as *const ());
    let n: L1Map<Oid, TrailingStopOrder<M>> = std::hint::black_box(L1Map::Small(VecDeque::new()));
    write_all(&n, w);
""")
    return s + '\n' + MAP.read_text(encoding="utf-8")


def build(out, text):
    shutil.copytree(SOURCE, out)
    manifest = out/'Cargo.toml'
    manifest.write_text(manifest.read_text(encoding="utf-8").replace('path = "../', f'path = "{SOURCE}/../'), encoding="utf-8")
    (out/'l/src/lib.rs').write_text(text, encoding="utf-8")
    env = dict(os.environ, CARGO_TARGET_DIR=str(out/'target'),
               RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0')
    subprocess.run(['cargo', '+1.95.0', 'build', '--locked', '--offline', '--release', '-j4'],
                   env=env, cwd=out, check=True)


if __name__ == '__main__':
    parent = ROOT/'work'/sys.argv[1]
    parent.mkdir()
    text = probe()
    for i in ('a', 'b'):
        build(parent/i, text)
