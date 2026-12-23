"""Static comparison of vault-summary collection calls. Run from repo root."""
import json
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'selector-clone-data'))
from replay import Linked, check, elf


def images(root):
    binary = root / 'release/recon'
    symbols = {}
    for line in subprocess.check_output(['nm', '-S', binary], text=True).splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[2] in ('t', 'T'):
            symbols[parts[3]] = int(parts[0], 16), int(parts[1], 16)
    objects = {}
    for path in sorted((root / 'release/deps').glob('recon-*.vault_summaries_select-*.rcgu.o')):
        objects.update(elf.functions(path.read_bytes()))
    return elf.Target(), Linked(binary), symbols, objects


def edge(image, start, body, i, indirect=False):
    opcode = b'\xff\x15' if indirect else b'\xe8'
    check(body[i-len(opcode):i], opcode)
    dest = start + i + 4 + struct.unpack_from('<i', body, i)[0]
    return (dest, image.pointer(dest)) if indirect else (None, dest)


def reject(fn):
    try:
        fn()
    except ValueError:
        return
    raise ValueError('mutation accepted')


def run(root):
    t, src, syms, objs = images(root)
    [(caller, (obj, rel))] = [(k, v) for k, v in objs.items()
                              if 'spec_from_iter_nested' in k and '12VaultSummary' in k]
    name, = [r['symbol'] for r in rel if r['offset'] == 448]
    base, size = syms[caller]
    check((size, t.fde_extent(0x235d840)), (586, 792))
    first = t.read(0x235da2a, 27)
    compiled = src.read(base+425, 27)
    check(first[:23], compiled[:23])
    check(edge(t, 0x235da2a, first, 23), (None, 0x231e050))
    check(edge(src, base+425, compiled, 23), (None, syms[name][0]))
    reject(lambda: check(first[:12]+b'\x70'+first[13:23], compiled[:23]))
    result = []
    for va, key, expected in [
        (0x231e050, 'do_reserve_and_handle', {19:0x141e264, 96:0x231dc90, 138:0x141e264}),
        (0x231dc90, 'finish_grow', {111:0x635a790, 125:0x635a7a0, 168:0x63577f0, 179:0x6355830})
    ]:
        check(key in name, True)
        body, rows = objs[name]
        base, n = syms[name]
        check((t.fde_extent(va), len(body)), (n, n))
        target, linked = t.read(va, n), src.read(base, n)
        check([r['offset'] for r in rows], list(expected))
        mask, calls = set(), []
        for r in rows:
            i, sym = r['offset'], r['symbol']
            indirect = expected[i] != 0x231dc90
            check((r['kind'], r['width'], r['addend']), (9 if indirect else 4, 4, -4))
            slot, dest = edge(t, va, target, i, indirect)
            local_slot, local = edge(src, base, linked, i, indirect)
            check((dest, local), (expected[i], syms[sym][0]))
            if not indirect:
                next_name = sym
                wrong = bytearray(target)
                wrong[i] ^= 1
                reject(lambda: check(edge(t, va, wrong, i)[1], expected[i]))
            calls.append(dict(offset=i, symbol=elf.plain_name(sym), target_slot=slot,
                              target=hex(dest), linked_slot=local_slot, linked=hex(local)))
            mask.update(range(i, i+4))
        for b in (target, linked):
            check([i for i in range(n) if i not in mask and body[i] != b[i]], [])
        result.append(dict(va=hex(va), symbol=elf.plain_name(name), size=n,
                           object_hex=body.hex(), linked_hex=linked.hex(), target_hex=target.hex(),
                           raw_equal=sum(a == b for a,b in zip(body,target)), calls=calls))
        name = next_name
    return dict(target=elf.sha(t.blob), caller_target_hex=first.hex(), caller_linked_hex=compiled.hex(),
                caller_linked_va=hex(syms[caller][0]+425), results=result,
                rejected=['stride 112', 'redirected finish_grow'])


if __name__ == '__main__':
    print(json.dumps(run(Path(sys.argv[1])), indent=2))
