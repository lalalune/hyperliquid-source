"""One-change variants of the replay cold-quorum load model (negative and positive controls for the README).

  python3 -B experiments.py OUTDIR

Each variant copies model/ into OUTDIR, applies one textual change to node/src/node.rs, builds it with the
same flags as build.sh and prints the verify.py summary. The vendored paths are rewritten to this checkout.
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402

DYN = """    pub d: Box<dyn std::any::Any + Send + Sync>,
    pub d2: Box<dyn std::any::Any + Send + Sync>,
    pub d3: Box<dyn std::any::Any + Send + Sync>,
    pub rest: [u64; 8],"""
TWO = """            .unwrap();
    let cfg = cfg?;"""
VARIANTS = [
    ("baseline", []),
    ("one statement: .unwrap()? keeps the path drop in both arms",
     [(TWO, "            .unwrap()?;"), ("let cfg: Option<ColdQuorum> =", "let cfg: ColdQuorum =")]),
    ("no spare slot before n",
     [("c: [u64; 4], spare: std::mem::MaybeUninit<u64>, n: u64 }", "c: [u64; 4], n: u64 }"),
      ("spare: std::mem::MaybeUninit::uninit(), ", "")]),
    ("make_parts cannot unwind",
     [("if std::hint::black_box((ctx, cfg, flag, name)).3.len() == 1", "if false")]),
    ("Live drop cannot unwind (no dyn boxes)",
     [(DYN, "    pub rest: [u64; 14],")]),
    ("LivePayload drop with one caller (drop_live forgets its argument)",
     [("    let x = std::hint::black_box(x);\n    drop(x);", "    std::mem::forget(std::hint::black_box(x));")]),
]


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    target = verify.TARGET.read_bytes()
    env = dict(os.environ, RUSTC_BOOTSTRAP='1', RUSTFLAGS='-Zshare-generics=no')
    for k, (name, edits) in enumerate(VARIANTS):
        work = out / ('v%d' % k)
        if work.exists():
            shutil.rmtree(work)
        shutil.copytree(PACKET / 'model', work, ignore=shutil.ignore_patterns('target'))
        for rel, up in (('Cargo.toml', '../../../../'), ('node/Cargo.toml', '../../../../../')):
            p = work / rel
            p.write_text(p.read_text().replace(up, str(ROOT) + '/'))
        src = work / 'node/src/node.rs'
        text = src.read_text()
        for old, new in edits:
            verify.require(text.count(old) == 1, "variant anchor: " + name)
            text = text.replace(old, new)
        src.write_text(text)
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '-q'], cwd=work, env=dict(
            env, CARGO_TARGET_DIR=str(out / 'target')), check=True)
        models = verify.model_bodies(out / 'target/release/hl')
        doc = verify.build(target, models)['functions']['replay-load']
        c = doc['comparison']
        print(json.dumps({'variant': name, 'model_bytes': doc['model']['bytes'],
                          'model_instructions': c['model_instructions'],
                          'aligned_equal_instructions': c['aligned_equal_instructions'],
                          'residual_hunks': len(c['residual_hunks'])}))


if __name__ == '__main__':
    main()
