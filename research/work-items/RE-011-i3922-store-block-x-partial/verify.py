'''Recompute the partial 0x2a0c920 comparison (issue 3922). MIT.
Default: compare the committed candidate.bin with the #115 body (lengths, normalized objdump diff).
--rebuild: rebuild harness/ in a temporary directory and require the body to equal candidate.bin.'''
import argparse, glob, hashlib, os, re, shutil, subprocess, sys, tempfile
from pathlib import Path
PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(ROOT / 'research' / 'work-items' / 'RE-002-node115-std-census'))
from elf_index import sections  # noqa: E402
START, END = 0x2A0C920, 0x2A0CED9
TARGET_SHA = 'a16f5fdd564f000ae23b4b4928782f7124f3d2359ed5f884e0bafb53568913ac'
CAND_SHA = '4f3cb4b627a4f9d601e5925c21780c7ea955298715015f1a613ff4716dd1fb61'
SYMBOL_KEY = '_ZN5mybin7block_x28_' + chr(36) + 'u7b' + chr(36) + chr(36) + 'u7b' + chr(36) + 'closure'


def norm_lines(blob):
    with tempfile.NamedTemporaryFile(suffix='.bin') as f:
        f.write(blob)
        f.flush()
        out = subprocess.run(['objdump', '-D', '-b', 'binary', '-mi386:x86-64', '-M', 'intel', '--no-show-raw-insn', f.name],
                             capture_output=True, text=True, check=True).stdout
    rows = [l.split('\t', 1)[1] for l in out.splitlines()[7:] if '\t' in l]
    return [re.sub(r'0x[0-9a-f]+', 'N', r) for r in rows]


def diff_count(a, b):
    import difflib
    return sum(1 for l in difflib.unified_diff(a, b, n=0, lineterm='') if l[:1] in '+-' and l[:3] not in ('+++', '---'))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--rebuild', action='store_true')
    a = ap.parse_args()
    elf = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    text = [s for s in sections(elf) if s['name'] == '.text'][0]
    off = text['offset'] + START - text['address']
    tgt = elf[off:off + END - START]
    cand = (PACKET / 'candidate.bin').read_bytes()
    assert hashlib.sha256(tgt).hexdigest() == TARGET_SHA, 'target body changed'
    assert hashlib.sha256(cand).hexdigest() == CAND_SHA, 'candidate changed'
    assert (len(cand), len(tgt)) == (1481, 1465), (len(cand), len(tgt))
    t, c = norm_lines(tgt), norm_lines(cand)
    n = diff_count(c, t)
    print('target', len(tgt), 'B', len(t), 'lines; candidate', len(cand), 'B', len(c), 'lines; differing normalized lines', n)
    assert n == 11, n
    if a.rebuild:
        with tempfile.TemporaryDirectory() as td:
            h = Path(td) / 'harness'
            shutil.copytree(PACKET / 'harness', h)
            env = dict(os.environ, CARGO_TARGET_DIR=str(Path(td) / 'target'))
            subprocess.run(['cargo', '+1.95.0', 'rustc', '-q', '--offline', '--locked', '-p', 'mybin', '--release', '--bin', 'mybin', '--', '-C', 'save-temps'], cwd=h, env=env, check=True)
            from census import object_functions
            hits = [code for o in sorted(glob.glob(str(Path(td) / 'target' / 'release' / 'deps' / 'mybin-*.rcgu.o')))
                    for syms, code, rels in object_functions(open(o, 'rb').read()) if syms and syms[0].startswith(SYMBOL_KEY)]
        assert len(hits) == 1 and hits[0] == cand, 'rebuilt candidate differs'
        print('PASS (REBUILD): candidate.bin reproduced byte for byte')
    print('PARTIAL: lengths differ (1481 vs 1465); no byte window claimed')


if __name__ == '__main__':
    main()
