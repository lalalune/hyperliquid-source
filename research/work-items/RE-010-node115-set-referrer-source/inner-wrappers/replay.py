"""MIT. From repo root, build comparison objects only. No target execution."""
import hashlib
import json
import subprocess as sp
import sys
from pathlib import Path
from struct import iter_unpack, unpack_from
from tempfile import TemporaryDirectory

sys.path.insert(0, 'tools')
from elf_index import sections
from fde_extents import fde_extents

PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def section(data, name):
    row, = [s for s in sections(data) if s['name'] == name]
    return data[row['offset']:row['offset'] + row['size']]


def build(tmp, rust, symbol):
    path = tmp / 'nested.o'
    (tmp / 'nested.rs').write_text(rust, encoding="utf-8")
    sp.run(['rustc', '--edition=2021', '--crate-type=lib', '--emit=obj',
            '-O', '-Coverflow-checks=yes', 'nested.rs'], cwd=tmp, check=True)
    data = path.read_bytes()
    body = section(data, '.text.nested')
    (offset, info, addend), = iter_unpack('<QQq', section(data, '.rela.text.nested'))
    sym = unpack_from('<IBBHQQ', section(data, '.symtab'), (info >> 32) * 24)
    name = section(data, '.strtab')[sym[0]:].split(b'\0')[0].decode()
    assert (name, sym[3], info & 0xffffffff, addend) == (symbol, 0, 9, -4)
    assert body[offset-2:offset+4] == bytes.fromhex('ff1500000000')
    return body, dict(offset=offset, width=4, kind=9, addend=addend, symbol=name)


def displacement(data, i):
    return unpack_from('<i', data, i)[0]


def differences(a, b):
    assert len(a) == len(b)
    return [i for i, (x, y) in enumerate(zip(a, b)) if x != y]


def replay(folder, index, starts, size, slot, writer, symbol):
    if not __debug__:
        raise RuntimeError("Replay requires assertions")
    elf = Path('artifacts/node/115/hl-node').read_bytes()
    assert sha(elf) == PIN
    _, rows, _ = fde_extents(elf)
    extents = {r['start']: r['end'] for r in rows if r['section'] == '.text'}
    text, ro = (next(s for s in sections(elf) if s['name'] == n)
                for n in ('.text', '.rodata'))
    assert text['address'] - text['offset'] == 4096 and ro['address'] == ro['offset']
    rel, = [r for r in iter_unpack('<QQq', section(elf, '.rela.dyn')) if r[0] == slot]
    assert rel == (slot, 8, writer)
    rust = (folder / 'nested.rs').read_text(encoding="utf-8")
    with TemporaryDirectory(dir='work') as d:
        tmp = Path(d)
        first, _ = build(tmp, rust.replace('len().min(101) == 101', 'len() >= 101'), symbol)
        source, field = build(tmp, rust, symbol)
    with TemporaryDirectory(dir='work') as d:
        assert build(Path(d), rust, symbol) == (source, field)
    i = field['offset']
    assert len(source) == size
    print('RE-010 #115', PIN, 'index', index, 'two builds equal', sha(source))
    print('rust', sha(rust.encode()), 'earlier', first.hex())
    print('source', source.hex(), field)
    results = []
    for va, table, router, end in zip(starts, (0x60a360, 0x927b08),
                                       (0x2bdbaa0, 0x55f99b0), (0x2bdcb65, 0x55faa79)):
        assert extents[router] == end and extents[va] == va + size
        entry = table + 4 * index
        arm = table + displacement(elf, entry)
        assert router <= arm < arm + 40 <= end
        call = elf[arm-4096:arm-4096+40]
        assert call[35] == 0xe8 and arm + 40 + displacement(call, 36) == va
        target = elf[va-4096:va-4096+size]
        print('entry', hex(entry), elf[entry:entry+4].hex(), 'arm', hex(arm), call.hex())
        print('FDE', hex(va), hex(extents[va]), sha(target), target.hex())
        print('earlier differences', differences(first, target))
        diff = differences(source, target)
        print('raw differences', diff, 'equal', size-len(diff), '/', size)

        def matches(body, binding):
            return (all(i <= n < i+4 for n in differences(source, body))
                    and va + i + 4 + displacement(body, i) == slot
                    and binding == (slot, 8, writer))

        assert matches(target, rel) and len(diff) == 4
        for n in range(size):
            changed = bytearray(target)
            changed[n] ^= 1
            assert not matches(changed, rel)
        assert not matches(target, (slot, 8, writer+1))
        print('matched outside field', size-4, 'slot', hex(slot), 'writer FDE',
              hex(writer), hex(extents[writer]), 'controls rejected', size+1)
        results.append(dict(start=va, end=va+size, target_body_sha256=sha(target),
                            source_sha256=sha(source), raw_equal=size-len(diff),
                            relocations=[dict(field, destination=hex(slot), linked=hex(writer))]))
    assert (folder / 'rebuilt.hex').read_text(encoding="utf-8").strip() == source.hex()
    print(json.dumps(results, indent=2))
    assert json.loads((folder / 'records.json').read_text(encoding="utf-8")) == results


if __name__ == '__main__':
    replay(Path(__file__).parent, 26, (0x23853b0, 0x532ec80), 181,
           0x64e50b0, 0x3c17590, 'assign')
