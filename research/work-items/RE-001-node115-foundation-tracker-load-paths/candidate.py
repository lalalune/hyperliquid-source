"""Unmatched same-extent candidates of this packet: FileModTimeTracker::<T>::reload_if_changed for the 32-byte
ring-or-tree value (node 0x2c7e9d0, T = FirewallIps, and its same-shape twin 0x57d27d0).

    python3 -B candidate.py --build DIR   take the body from DIR (made by rebuild.py --build DIR), write candidate.*
    python3 -B candidate.py               compare the stored candidate.bin with both node extents
"""
import difflib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-state-encoders'))
import engine  # noqa: E402

TARGETS = (0x2c7e9d0, 0x57d27d0)
SIZE = 1176


def norm(code, at):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.syntax = capstone.CS_OPT_SYNTAX_INTEL
    return [i.mnemonic + ' ' + re.sub('0x[0-9a-f]+', 'X', i.op_str) for i in md.disasm(code, at)]


def compare(image, body):
    out = []
    for start in TARGETS:
        target = image.body(start)
        a, b = norm(body, 0), norm(target, start)
        m = difflib.SequenceMatcher(None, a, b, autojunk=False)
        same = sum(x.size for x in m.get_matching_blocks())
        mnem = difflib.SequenceMatcher(None, [x.split()[0] for x in a], [x.split()[0] for x in b], autojunk=False)
        out.append(dict(start=hex(start), target_bytes=len(target), candidate_bytes=len(body), equal=body == target,
                        instructions=[len(a), len(b)], equal_normalized_instructions=same,
                        equal_mnemonics=sum(x.size for x in mnem.get_matching_blocks())))
    return out


def main():
    image = engine.Image((engine.ROOT / 'artifacts/node/115/hl-node').read_bytes())
    if '--build' in sys.argv:
        deps = Path(sys.argv[sys.argv.index('--build') + 1]) / 'units16/release/deps'
        found = [(n, b, f) for n, b, f, _ in engine.functions_of(deps) if 'reload_if_changed' in n and len(b) == SIZE]
        engine.require(len(found) == 1, f'expected one {SIZE}-byte reload_if_changed, found {len(found)}')
        name, body, fields = found[0]
        (HERE / 'candidate.bin').write_bytes(body)
        records = [dict(start=t, end=t + len(image.body(t)), symbol=engine.S.short(name), configuration='units16',
                        source_offset=0, source_body_sha256=engine.digest(body), relocations=[f for f, _ in fields])
                   for t in TARGETS]
        (HERE / 'candidate.json').write_text(json.dumps(dict(target_sha256=engine.S.SHA, records=records), indent=1, sort_keys=True) + chr(10))
    body = (HERE / 'candidate.bin').read_bytes()
    for row in compare(image, body):
        print(json.dumps(row, sort_keys=True))


if __name__ == '__main__':
    main()
