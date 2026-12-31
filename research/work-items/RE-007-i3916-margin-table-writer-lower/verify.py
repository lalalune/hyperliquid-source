#!/usr/bin/env python3
"""Record 0x274e900 and its twin 0x4d71b30 as unmatched same-extent candidates of the
MarginTable MessagePack writer built from src/node115-risk-margin-table-serde."""
import io
import json
import runpy
import struct
import subprocess
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PRIOR = Path('research/work-items/RE-007-i3916-risk-table-writer-cfg')
cfg = runpy.run_path(str(PRIOR / 'verify.py'))
sys.path.insert(0, 'tools')
from byte_progress import compare

tier = cfg['tier']
require, decode, sha = cfg['require'], cfg['decode'], cfg['sha']
LOWER, SIZE, TWIN = cfg['START'], cfg['SIZE'], 0x4D71B30
MOVED = {827: 803, 858: 834}


def node():
    raw = Path('artifacts/node/115/hl-node').read_bytes()
    require(sha(raw) == tier['SHA'], 'node digest')
    elf = ELFFile(io.BytesIO(raw))
    fdes = {r['start']: r['end'] for r in tier['eh_frame_records'](raw)[1]}

    def read(va, size):
        pos, = elf.address_offsets(va, size)
        return raw[pos:pos + size]
    return fdes, read


def record(start, upper, body, rels, dests):
    """Aligned RELA fields only; the two moved deallocation fields stay unmasked."""
    fields, bindings = [], []
    for pos, kind, add, symbol in rels:
        q = MOVED.get(pos, pos)
        bindings.append(dict(source=pos, target=q, destination=hex(dests[pos]), symbol=symbol,
                             kind=kind, addend=add))
        if pos == q:
            fields.append(dict(offset=pos, width=4, kind=kind, addend=add, symbol=symbol))
    result = compare(body, upper, fields)
    require(len(fields) == 24 and not result['relocation_qualified'], 'aligned mask')
    return dict(target_sha256=tier['SHA'], start=start, end=start + SIZE,
                target_body_sha256=sha(upper), source_body_sha256=sha(body),
                relocations=fields, bindings=bindings, comparison=result)


def twin(lower, upper, rels):
    """0x4d71b30 equals 0x274e900 outside the 26 operand fields; each field is decoded."""
    require(len(upper) == len(lower) == SIZE, 'twin length')
    fields = set()
    dests = {}
    for pos, kind, add, symbol in rels:
        q = MOVED.get(pos, pos)
        fields.update(range(q, q + 4))
        disp = struct.unpack_from('<i', upper, q)[0]
        dests[pos] = TWIN + q + 4 + disp
    diff = [i for i in range(SIZE) if lower[i] != upper[i] and i not in fields]
    require(not diff, 'twin difference')
    return dests


def main():
    print(HERE.name, tier['SHA'], capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    print('cd', Path(tier['CRATE']).resolve().relative_to(Path.cwd().resolve()), 'RUSTFLAGS =', cfg['FLAGS'], 'command =', *cfg['CMD'])
    lower = cfg['target']()
    built = cfg['build']()
    require(built == cfg['build'](), 'two clean builds')
    symbol, body, rels = built
    print('repeated build identical', symbol)
    cfg['compare'](body, rels, lower)
    fdes, read = node()
    require(fdes.get(TWIN) == TWIN + SIZE, 'twin FDE')
    upper = read(TWIN, SIZE)
    low = {pos: cfg['FIELDS'][pos][0] for pos, _, _, _ in rels}
    up = twin(lower, upper, rels)
    for pos in sorted(up):
        print('field', pos, hex(low[pos]), '->', hex(up[pos]))
    for name, start, data, dests in [('lower', LOWER, lower, low), ('twin', TWIN, upper, up)]:
        rec = record(start, data, body, rels, dests)
        print(name, hex(start), 'target', rec['target_body_sha256'], 'comparison', rec['comparison'])
        out = HERE / ('records-%x.json' % start)
        text = (json.dumps(rec, indent=2, sort_keys=True) + '\n').encode()
        if sys.argv[1:] == ['--write']:
            out.write_bytes(text)
        require(out.read_bytes() == text, out.name)
        print(out.name, sha(text))
    if sys.argv[1:] == ['--write']:
        (HERE / 'writer.bin').write_bytes(body)
    require((HERE / 'writer.bin').read_bytes() == body, 'writer.bin')
    print('writer.bin', sha(body))
    for pos in (653, 792, 863):
        tier['reject']('twin difference', twin, lower, tier['flip'](upper, pos), rels)
    print('UNMATCHED same-extent candidates: block layout differs, no raw-equal credit')


if __name__ == '__main__':
    main()
