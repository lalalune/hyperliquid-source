"""Direct-call sequence of the catch-up end-of-block step 0x2d25620 beside the registered end-of-block root step
0x5a07ec0 and its two history-record callees 0x5a03fa0 / 0x5a046f0 (issue 3923 owner decision).

The captured binary is read as data and never run. Runs of the same direct target are collapsed to 'target xN'.
Indirect calls (GOT) are counted per function but not listed. Labels come from the node115 registry shards.
Usage: python3 -B structure.py
"""
import bisect, json
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
BIN = ROOT / 'artifacts/node/115/hl-node'
FUNCS = [(0x2d25620, 8099), (0x5a07ec0, 2140), (0x5a03fa0, 1868), (0x5a046f0, 1868)]


def registry():
    index = json.loads((ROOT / 'research/byte-windows.json').read_text())
    ws = list(index['windows'])
    for shard in index['shards']:
        ws += json.loads((ROOT / shard).read_text())['windows']
    ws = sorted((w for w in ws if w['target'] == 'node115'), key=lambda w: w['start'])
    return ws, [w['start'] for w in ws]


def label(x, ws, starts):
    i = bisect.bisect_right(starts, x) - 1
    if i >= 0 and ws[i]['start'] <= x < ws[i]['end']:
        w = ws[i]
        return '%s/%s %s' % (w['component'], w.get('dependency') or '-', w['label'][:70])
    return 'unregistered'


def main():
    ws, starts = registry()
    f = open(BIN, 'rb')
    text = ELFFile(f).get_section_by_name('.text')
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start, size in FUNCS:
        f.seek(text['sh_offset'] + start - text['sh_addr'])
        seq, indirect = [], 0
        for i in md.disasm(f.read(size), start):
            if i.mnemonic != 'call':
                continue
            if not i.op_str.startswith('0x'):
                indirect += 1
                continue
            x = int(i.op_str, 16)
            if seq and seq[-1][0] == x:
                seq[-1][1] += 1
            else:
                seq.append([x, 1])
        print('== 0x%x %d B: %d direct call sites, %d indirect' % (start, size, sum(n for _, n in seq), indirect))
        for x, n in seq:
            print('  0x%x x%d %s' % (x, n, label(x, ws, starts)))


if __name__ == '__main__':
    main()
