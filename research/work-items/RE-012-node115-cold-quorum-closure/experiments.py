"""Rebuild source variants of the model and print verify.py --trial summaries (one JSON line per variant).

  python3 -B experiments.py OUTDIR [name ...]
Each variant edits a copy of model/ with exact string replacements; vendored paths are rewritten to absolute ones.
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
NODE = 'node/src/lib.rs'
L1 = 'l1/src/lib.rs'
ASSERT = """        let quorum_hash = quorum.hash;
        assert_eq!(hash, quorum_hash, "cold quorum l1 hash mismatch: computed={hash:?} quorum={quorum_hash:?}");"""
VARIANTS = {
    'committed': [],
    'whole-computed-not-destructured': [
        (NODE, 'let Computed { v1, v2, x, hash, h2, .. } = compute(l1);', 'let c = compute(l1);'),
        (NODE, ASSERT, """        assert_eq!(c.hash, quorum.hash, "cold quorum l1 hash mismatch: computed={:?} quorum={:?}", c.hash, quorum.hash);"""),
        (NODE, 'Out { v1, v2, x, h2 }', 'Out { v1: c.v1, v2: c.v2, x: c.x, h2: c.h2 }')],
    'assert-on-original-quorum-hash': [
        (NODE, ASSERT, """        assert_eq!(hash, quorum.hash, "cold quorum l1 hash mismatch: computed={hash:?} quorum={:?}", quorum.hash);""")],
    'system-allocator': [('hl/src/main.rs', 'static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;', 'static GLOBAL: std::alloc::System = std::alloc::System;')],
    'error-with-io-error': [(NODE, '    E19(Vec<String>),', '    E19(std::io::Error),')],
    'inner-without-repr-u8': [(NODE, '#[repr(u8)]\npub enum Inner', 'pub enum Inner')],
    'msgin-default-layout': [(NODE, '#[repr(C)]\npub struct MsgIn', 'pub struct MsgIn')],
    'manual-partialeq': [(L1, '#[derive(Clone, Copy, PartialEq, Eq, Debug)]', '#[derive(Clone, Copy, Debug)]'),
                         (L1, 'pub struct L1Hash(pub [u8; 32]);', 'pub struct L1Hash(pub [u8; 32]);\nimpl PartialEq for L1Hash {\n    fn eq(&self, other: &Self) -> bool {\n        self.0 == other.0\n    }\n}\nimpl Eq for L1Hash {}')],
    'state-default-layout': [(NODE, '#[repr(C)]\npub struct State', 'pub struct State')],
}


def run(name, outdir):
    work = outdir / name
    if work.exists():
        shutil.rmtree(work)
    shutil.copytree(PACKET / 'model', work / 'model', ignore=shutil.ignore_patterns('target'))
    for rel, old, new in VARIANTS[name]:
        path = work / 'model' / rel
        text = path.read_text()
        if text.count(old) != 1:
            raise SystemExit('variant %s: pattern not unique in %s' % (name, rel))
        path.write_text(text.replace(old, new))
    cargo = work / 'model' / 'Cargo.toml'
    cargo.write_text(cargo.read_text().replace('../../../../src/', str(ROOT / 'src') + '/'))
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '-q'], cwd=work / 'model', check=True,
                   env={**__import__('os').environ, 'CARGO_TARGET_DIR': str(work / 'target')},
                   stderr=subprocess.DEVNULL)
    out = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py'), '--model', str(work / 'target/release/hl'),
                          '--trial'], check=True, capture_output=True, text=True).stdout.strip()
    print(json.dumps({'variant': name, 'summary': json.loads(out)}), flush=True)


def main():
    outdir = Path(sys.argv[1]).resolve()
    names = sys.argv[2:] or list(VARIANTS)
    for name in names:
        run(name, outdir)


if __name__ == '__main__':
    main()
