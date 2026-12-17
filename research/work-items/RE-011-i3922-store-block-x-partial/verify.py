'''Recompute the partial 0x2a0c920 comparison (issue 3922). MIT.'''
import hashlib, pathlib, sys
ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
START, END = 0x2A0C920, 0x2A0CED9
TARGET_SHA = 'a16f5fdd564f000ae23b4b4928782f7124f3d2359ed5f884e0bafb53568913ac'
CAND_SHA = '9cf8c88a8e0b41ff7092e9cf35afc1006044217d64ec4d96ae9ceed4cc1644bf'
def main():
    elf = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    text = [s for s in sections(elf) if s['name'] == '.text'][0]
    off = text['offset'] + START - text['address']
    tgt = elf[off:off + END - START]
    cand = (pathlib.Path(__file__).parent / 'candidate.bin').read_bytes()
    assert hashlib.sha256(tgt).hexdigest() == TARGET_SHA, 'target body changed'
    assert hashlib.sha256(cand).hexdigest() == CAND_SHA, 'candidate changed'
    assert (len(cand), len(tgt)) == (1244, 1465), (len(cand), len(tgt))
    print('target', len(tgt), 'candidate', len(cand))
    print('PARTIAL: lengths differ; no byte window claimed')
if __name__ == '__main__':
    main()
