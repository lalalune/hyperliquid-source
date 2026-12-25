"""Build other forms of the harness and score lu::block_on and the drop glue (offline, nothing is run).

    python3 -B forms.py DIR      # DIR must be new; prints forms.log
"""
import difflib
import json
import re
import sys
from pathlib import Path

import rebuild

R = rebuild.R


def lines(body):
    out = []
    for x in R.MD.disasm(body, 0):
        text = re.sub(r'rip( [+-] 0x[0-9a-f]+)?', 'rip', f'{x.mnemonic} {x.op_str}')
        out.append(re.sub(r'0x[0-9a-f]+$', 'T', text) if x.mnemonic[0] == 'j' or x.mnemonic == 'call' else text)
    return out


FORMS = [  # name, edits as (file, old text, new text), codegen units of the harness crate
    ('source as given', [], (6, 5, 8)),
    ('edition 2021', [('Cargo.toml', 'edition = "2024"', 'edition = "2021"')], (6,)),
    ('no stand-ins', [('src/main.rs', '    hl_hf_probe::pads::all(up::RT.handle());\n', ''), ('src/lib.rs', 'pub mod pads;\n', '')], (6, 8)),
    ('dependencies in 4 units', [('Cargo.toml', 'overflow-checks = true\n', 'overflow-checks = true\ncodegen-units = 4\n')], (6,)),
]


def main():
    work = Path(sys.argv[1])
    work.mkdir(parents=True)
    packet, image = json.loads((rebuild.HERE / 'packet.json').read_text()), R.E.Image(R.E.S.NODE.read_bytes())
    targets = {0x15d6fd0: packet['rules'][0]['symbol'], 0x15d88a0: packet['rules'][1]['symbol']}
    for i, (what, edits, units) in enumerate(FORMS):
        def edit(directory):
            for name, old, new in edits:
                path = directory / name
                R.E.require(path.read_text().count(old) == 1, f'{what}: source text not found')
                path.write_text(path.read_text().replace(old, new))
        ws = work.resolve() / f'ws{i}'
        R.setup(ws, packet, edit)
        for n in units:
            functions = R.compile_units(ws, n, work.resolve() / 'target')
            for start, symbol in targets.items():
                target, rows = lines(image.body(start)), []
                for body, fields in [(b, R.named(f)) for s, b, f, _ in functions if re.search(symbol, s)]:
                    differ = sum(x[0] in '+-' and x[:3] not in ('+++', '---') for x in difflib.unified_diff(target, lines(body), lineterm='', n=0))
                    rows.append((differ, len(body), R.check(image, start, body, fields) is not None))
                if not rows:
                    print(f'{what}; units {n}; {start:#x}: no separate function, inlined', flush=True)
                    continue
                differ, size, equal = min(rows)
                print(f'{what}; units {n}; {start:#x}: {len(rows)} copies, best {size} of {image.ends[start] - start} bytes, '
                      f'{differ} differing lines, {"accepted" if equal else "rejected"}', flush=True)


if __name__ == '__main__':
    main()
