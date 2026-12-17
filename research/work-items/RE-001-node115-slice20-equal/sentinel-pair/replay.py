from itertools import product
from oracle import oracle, sentinel, folder, p, require

require(p['routes'][116] == 0x5379937)
evaluate, coverage = oracle(p['routes'][116], [
    0x537993e, 0x5379949, 0x537995f, 0x5379972, 0x5379996, 0x5379aed+2, 0x5379141])
rows = bytearray()
markers = [sentinel, sentinel-1, sentinel+1, 0]
for words in product(markers, repeat=4):
    for n in range(9):
        a, b = bytearray(range(56)), bytearray(range(56))
        for row, i, word in zip([a, b, a, b], [8, 8, 32, 32], words):
            row[i:i+8] = word.to_bytes(8, 'little')
            row[i+16:i+24] = (n if i == 8 else 8-n).to_bytes(8, 'little')
        for off in [None, *range(16, 25), *range(40, 49)]:
            trial = b.copy()
            if off in (24, 48):
                trial[off] = (trial[off]+1) % 9
            elif off is not None:
                trial[off] ^= 128
            rows.extend(a + trial + bytes([evaluate(a, trial)]))
coverage()
p['check'](folder, 'sentinel_pair', rows)
