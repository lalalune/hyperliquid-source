"""Check the archived Rust serializer objects at the paired conversion sites."""
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import runpy
from struct import unpack_from

if not __debug__:
    raise RuntimeError("assertions required")
prior = Path(__file__).resolve().parents[1] / 'i17906-caller-unwind'
log = StringIO()
with redirect_stdout(log):
    scan = runpy.run_path(str(prior / 'callers.py'))
assert log.getvalue() == (prior / 'routes.txt').read_text()
im = scan['im']
print(log.getvalue().splitlines()[0])
pads = {}
for line in log.getvalue().splitlines():
    fields = line.split()
    if fields[0] == 'free':
        release = int(fields[1], 16)
    if fields[0] == 'pad':
        pads[int(fields[1], 16)] = release

archive = Path('research/work-items/RE-010-alt-action-serializers')
blob = (archive / 'bodies.bin').read_bytes()
metadata = (archive / 'comparison.json').read_bytes()
print('archive bodies and comparison', sha256(blob).hexdigest(), sha256(metadata).hexdigest())
records = {r['start']: r for r in json.loads(metadata)['records']}
plt = 0x63f0a50
stub = im.get('.plt', plt, 6)
assert stub[:2] == b'\xff\x25'
slot = plt + 6 + unpack_from('<i', stub, 2)[0]
jump, = [r for r in im.elf.get_section_by_name('.rela.plt').iter_relocations()
         if r['r_offset'] == slot]
assert jump['r_info_type'] == 7 and jump['r_addend'] == 0
name = im.elf.get_section_by_name('.dynsym').get_symbol(jump['r_info_sym']).name
assert name == '_Unwind_Resume'
print('plt', hex(plt), stub.hex(), hex(slot), hex(jump['r_info']), name)


def destination(body, offset, base, kind):
    prefix = b'\xe8' if kind == 4 else b'\xff\x15'
    assert body[offset-len(prefix):offset] == prefix
    return base + offset + 4 + unpack_from('<i', body, offset)[0]


total = raw = masked = edges = 0
for base, free in sorted(pads.items()):
    fde = im.index[base]
    size = unpack_from('<I', im.get('.eh_frame', fde + 12, 4))[0]
    body = im.get('.text', base, size)
    first, second = scan['calls'][base]
    resume = free + 9
    assert body[free+6-base:resume-base] == bytes.fromhex('4889df')
    assert destination(body, resume+1-base, base, 4) == plt
    print('target', hex(base), size, sha256(body).hexdigest(),
          hex(free), body[free-base:resume+5-base].hex())
    if base not in records:
        assert base == 0x2893980
        print('no archived record')
        continue
    r = records[base]
    assert r['end'] == base + size
    start = r['source_offset']
    rust = blob[start:start+size]
    assert sha256(rust).hexdigest() == r['source_body_sha256']
    reloc = {}
    mask = set()
    for field, ref in zip(r['relocations'], r['refers'], strict=True):
        off = field['offset']
        assert field['width'] == 4 and 0 <= off <= size-4
        positions = set(range(off, off+4))
        assert not mask & positions
        mask.update(positions)
        reloc[off] = field['kind'], field['addend'], ref
    different = {i for i in range(size) if rust[i] != body[i]}
    assert different <= mask
    total += size
    raw += size - len(different)
    masked += len(mask)
    print('rust', start, r['source_body_sha256'], r['symbol'])
    print('raw equal', size-len(different), 'mask offsets', *sorted(reloc))
    decimal = '_ZN36node115_alt_trading_action_serialize5types7decimal'
    for pc, kind, symbol, expected in [
            (first, 4, decimal, 0x41c57f0), (second, 4, decimal, 0x41c57f0),
            (free, 9, '_rjem_sdallocx', 0x64df4a0), (resume, 4, name, plt)]:
        off = pc - base + (2 if kind == 9 else 1)
        assert reloc[off] == (kind, -4, ['symbol', symbol])
        assert destination(body, off, base, kind) == expected
        if kind == 9:
            assert im.rel[expected] == (8, 0x635de30)
        # This corruption passes a masked comparison but must lose the edge.
        bad = bytearray(body)
        bad[off] ^= 1
        assert off in mask and destination(bad, off, base, kind) != expected
        print(hex(pc), off, kind, symbol, hex(expected),
              body[pc-base:off+4].hex(), 'rejected', bad[off:off+4].hex())
        edges += 1
assert len(pads) == 20 and edges == 76
print('bytes', total, 'raw', raw, 'outside masks', total-masked, 'edges', edges)
