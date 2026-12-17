'''Recompute the partial 0x2a0bf50 comparison (issue 3922). MIT.'''
import hashlib, pathlib, sys
ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
START, END = 0x2A0BF50, 0x2A0C2CE
TARGET_SHA = '8793ce0518235a330734793ed51be8f2bee9b2b1209dc8cd289238d5e72c8341'
def main():
    elf = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    text = [s for s in sections(elf) if s['name'] == '.text'][0]
    off = text['offset'] + START - text['address']
    tgt = elf[off:off + END - START]
    cand = (pathlib.Path(__file__).parent / 'candidate.bin').read_bytes()
    assert hashlib.sha256(tgt).hexdigest() == TARGET_SHA, 'target body changed'
    assert len(cand) == len(tgt) == 894, (len(cand), len(tgt))
    equal = sum(a == b for a, b in zip(cand, tgt))
    print('length', len(tgt), 'raw_equal', equal, 'differing', len(tgt) - equal)
    assert equal == 756, equal
    print('PARTIAL: same length, not relocation-qualified; no byte window claimed')
if __name__ == '__main__':
    main()
