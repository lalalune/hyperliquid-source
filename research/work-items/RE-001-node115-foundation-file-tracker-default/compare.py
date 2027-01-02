"""Build harness/ (cargo +1.95.0, offline, locked) and compare its functions with node #115 instruction by instruction.

Static only: the node is read, never executed. Writes nothing into the packet; print the result to attempt.log.
  FT_TARGET_DIR=work/ft-target python3 -B compare.py > attempt.log
rip displacements and direct call/jump targets are normalized; everything else must match.
"""
import difflib, hashlib, json, os, re, subprocess, sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/fde_extents.py').exists())
node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
if not (hashlib.sha256(node).hexdigest() == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
tdir = Path(os.environ.get('FT_TARGET_DIR', ROOT / 'work/ft-default-target')).resolve()
env = dict(os.environ, CARGO_TARGET_DIR=str(tdir), RUSTFLAGS='-C link-arg=-Wl,--emit-relocs --cap-lints allow')
subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked', '--offline', '-q'], cwd=HERE / 'harness', env=env, check=True)
ours = ELFFile(open(tdir / 'release/file_tracker_app', 'rb'))
syms = [s for s in ours.get_section_by_name('.symtab').iter_symbols() if s['st_size'] and s['st_info']['type'] == 'STT_FUNC']
text = ours.get_section_by_name('.text')
md = Cs(CS_ARCH_X86, CS_MODE_64)


def norm(code, va):
    rows = []
    for x in md.disasm(code, va):
        s = re.sub(r'rip [+-] 0x[0-9a-f]+', 'rip+X', x.mnemonic + ' ' + x.op_str)
        if (x.mnemonic == 'call' or x.mnemonic.startswith('j')) and 'rip' not in s and '[' not in s:
            s = re.sub(r'0x[0-9a-f]+', 'T', s)
        rows.append(s)
    return rows


for f in json.loads((HERE / 'functions.json').read_text())['functions']:
    hit = [s for s in syms if all(k in s.name for k in f['symbol'])]
    if not (len(hit) == 1):
        raise AssertionError((f['symbol'], len(hit)))
    va, n = hit[0]['st_value'], hit[0]['st_size']
    mine = text.data()[va - text['sh_addr']:va - text['sh_addr'] + n]
    a, b = int(f['start'], 16), int(f['end'], 16)
    theirs = node[a - 0x1000:b - 0x1000]
    x, y = norm(theirs, a), norm(mine, 0)
    diff = [l for l in difflib.unified_diff(x, y, lineterm='', n=0) if l[:1] in '+-' and l[:3] not in ('---', '+++')]
    print('%s..%s node %d B %d insns | ours %s %d B %d insns | differing normalized lines %d (node %d, ours %d)' % (
        f['start'], f['end'], b - a, len(x), hit[0].name, n, len(y), len(diff),
        sum(l[0] == '-' for l in diff), sum(l[0] == '+' for l in diff)))
    for l in difflib.unified_diff(x, y, 'node', 'ours', lineterm='', n=1):
        print('   ', l)
