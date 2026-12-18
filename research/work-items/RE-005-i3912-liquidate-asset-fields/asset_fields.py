"""Compare the two already registered asset dependencies in their caller's build."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-005-i3912-liquidate-rmp')
import build
import liquidate as l

R, require = l.R, l.require


def main(directory, rebuild, inner, scalar):
    if rebuild:
        with tempfile.TemporaryDirectory(dir='work') as tmp:
            build.HERE = Path(tmp).resolve()
            src = (HERE / ('inner.patch' if inner else 'plain.patch')).read_text()
            if scalar:
                src = src.replace('Plain<u32>', 'u32')
            (build.HERE / 'candidate.patch').write_text(src)
            build.build(directory, False)
    image = R.Image(R.NODE.read_bytes())
    print('RE-005 #3912 node #115', R.SHA)
    functions, shared = l.extract(directory)
    packet = json.loads((l.HERE / 'comparison.json').read_text())
    deps = []
    for shard in ('01', '05', '06'):
        deps.extend(json.loads(Path(f'research/byte-windows/dep-vendored-crates-{shard}.json').read_text())['windows'])
    for parent in packet['records']:
        start = parent['start']
        size, _, witness = l.TARGETS[start]
        name, = [n for n, (_, b, _) in functions.items() if len(b) == size and R.short(n) == parent['symbol']]
        _, body, fields = functions[name]
        if inner:
            diff = R.compare(body, image.body(start), [f for f, _ in fields])['non_relocation_difference_offsets']
            print(hex(start), '&asset.0 fixed differences', diff)
            lo = 662 if size == 820 else 813
            require(diff == list(range(lo, lo+9)), 'inner-field control')
            continue
        require(R.digest(body) == parent['unlinked_sha256'], 'parent bytes')
        require([f for f, _ in fields] == [{k: p[k] for k in ('offset', 'width', 'addend', 'kind')}
                                          for p in parent['placements']], 'parent relocation layout')
        candidates = [(i, v) for i, (_, (k, v)) in enumerate(fields)
                      if k == 'symbol' and '15serialize_field' in v and len(functions[v][1]) == 134]
        index, child = candidates[0]
        require(len(candidates) == 1, 'asset specialization')
        obj, code, rel = functions[child]
        site = parent['placements'][index]
        a = site['destination']
        require(site['symbol'] == R.short(child) and image.operand(start, site['offset']) == a, 'caller')
        group = {i.operands[0].imm for i in l.DIS.disasm(image.body(witness), witness)
                 if i.mnemonic == 'call' and i.imm_size == 4}
        placed = bytearray(code)
        require([f['offset'] for f, _ in rel] == [47, 69], 'field offsets')
        for f, (kind, v) in rel:
            p = f['offset']
            require(f['width'] == 4 and f['kind'] == 4 and f['addend'] == -4 and
                    kind == 'symbol' and placed[p:p+4] == bytes(4), 'PLT32')
            w, = [w for w in deps if w['start'] in group and R.short(v)+'17h' in w['label']]
            dst = w['start']
            require(w['end'] == image.ends[dst] and R.digest(image.body(dst)) == w['target_body_sha256'], 'callee')
            placed[p:p+4] = (dst-a-p-4).to_bytes(4, 'little', signed=True)
            print(hex(start), hex(a), p, R.short(v), hex(dst), len(functions[v][1]), len(image.body(dst)))
        target = image.body(a)
        masks = [f for f, _ in rel]
        result = R.compare(code, target, masks)
        require(result['relocation_qualified'] and placed == target, 'comparison')
        for p in (0, 47, 69):
            bad = placed.copy()
            bad[p] ^= 1
            require(bad != target, 'mutation')
        require(not R.compare(bytes([code[0]^1])+code[1:], target, masks)['relocation_qualified'], 'opcode')
        print('unlinked', result['raw_equal_bytes'], R.digest(code), 'placed', len(placed), R.digest(placed))
        l.owned.M.unwind(image, obj, child, a)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    parser.add_argument('--build', action='store_true')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--inner', action='store_true')
    group.add_argument('--scalar', action='store_true')
    args = parser.parse_args()
    main(args.directory, args.build, args.inner, args.scalar)
