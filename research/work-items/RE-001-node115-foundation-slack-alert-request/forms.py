"""Build other source forms of the Slack alert request poll and score both targets (offline, nothing is run).

    python3 -B forms.py DIR      # DIR must be new; prints forms.log
"""
import difflib
import json
import re
import sys
from pathlib import Path

import rebuild as R

SOURCE = """    let val = tokio::time::timeout(up::duration_from_seconds(t), f)
        .await
        .map_err(|e| anyhow!("lu::timeout {name}: {e}"))?;
"""
MATCH = """    let val = match tokio::time::timeout(up::duration_from_seconds(t), f).await {
        Ok(val) => val,
        Err(e) => return Err(anyhow!("lu::timeout {name}: {e}")),
    };
"""
FORMS = [  # name, file, old text, new text, codegen units
    ('source as given', None, None, None, (10, 8)),
    ('match with early return in timed', 'src/lu.rs', SOURCE, MATCH, (10, 8)),
    ('no use of the elapsed time after the wait', 'src/lu.rs', '    let _timing = ({ now }.elapsed(), log, t);\n', '    let _ = (now, log);\n', (10, 8)),
    ('no other users of format_err and the parts drop', 'src/main.rs', '    hl_hf_probe::slack_alert::other_users();\n', '', (10, 8)),
    ('other unit counts', None, None, None, (4, 9, 32)),
]


def lines(body):
    out = []
    for x in R.MD.disasm(body, 0):
        text = re.sub(r'rip( [+-] 0x[0-9a-f]+)?', 'rip', f'{x.mnemonic} {x.op_str}')
        out.append(re.sub(r'0x[0-9a-f]+$', 'T', text) if x.mnemonic[:1] == 'j' or x.mnemonic == 'call' else text)
    return out


def main():
    work = Path(sys.argv[1])
    work.mkdir(parents=True)
    packet, image = json.loads((R.HERE / 'packet.json').read_text()), R.E.Image(R.E.S.NODE.read_bytes())
    targets = {a: lines(image.body(a)) for a in (0x1585050, 0x15a0890)}
    symbol = packet['rules'][0]['symbol']
    for i, (what, name, old, new, units) in enumerate(FORMS):
        def edit(directory):
            if name:
                path = directory / name
                R.E.require(path.read_text().count(old) == 1, f'{what}: source text not found')
                path.write_text(path.read_text().replace(old, new))
        ws = work.resolve() / f'ws{i}'
        R.setup(ws, packet, edit)
        for n in units:
            found = [(body, R.named(fields)) for symbol_name, body, fields, _ in R.compile_units(ws, n, work.resolve() / 'target') if re.search(symbol, symbol_name)]
            for start, target in targets.items():
                rows = []
                for body, fields in found:
                    differ = sum(x[0] in '+-' and x[:3] not in ('+++', '---') for x in difflib.unified_diff(target, lines(body), lineterm='', n=0))
                    rows.append((differ, len(body), R.check(image, start, body, fields) is not None))
                differ, size, equal = min(rows, default=(None, None, False))
                print(f'{what}; units {n}; {start:#x}: {len(found)} copies, best {size} of {image.ends[start] - start} bytes, '
                      f'{differ} differing lines, {"accepted" if equal else "rejected"}', flush=True)


if __name__ == '__main__':
    main()
