"""Codegen-unit probe for the nested QC check 0x595fd20 (static; no captured binary is run).

Builds this packet's unchanged src/main.rs with codegen-units 16 (the packet build) and 1, then reports for each:
body length, the longest prefix in which every byte outside the rebuild's own relocation fields equals node #115,
and a capstone comparison with branch targets and RIP displacements normalized (leading equal instructions and
difflib matched instructions). Variant bada_string changes only the payload of tag 0x13 to BadA(String).
Usage from the repository root:
  python3 -B research/work-items/RE-008-node115-consensus-nested-qc-decision-bytes/cgu_probe.py
"""
import importlib.util, os, re, shutil, subprocess
import capstone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


R = load('nested_qc_rebuild', HERE / 'rebuild.py')
D = load('qc_error_drop_rebuild', ROOT / 'research/work-items/RE-008-node115-consensus-qc-error-drop-bytes/rebuild.py')


VARIANTS = dict(packet=None, bada_string=('    BadA { msg: String, n: u64 },', '    BadA(String),'))


def norm(code, va):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rows = []
    for i in md.disasm(code, va):
        ops = i.op_str
        if i.mnemonic.startswith('j') or i.mnemonic == 'call':
            ops = 'T' if re.fullmatch(r'0x[0-9a-f]+', ops) else ops
        ops = re.sub(r'rip [+-] 0x[0-9a-f]+', 'rip+R', ops)
        rows.append(i.mnemonic + ' ' + ops)
    return rows


def manifest_dir(name, edit):
    if edit is None:
        return HERE / 'Cargo.toml'
    d = ROOT / 'work/re008-nested-qc-cgu' / ('src-' + name)
    (d / 'src').mkdir(parents=True, exist_ok=True)
    for f in ('Cargo.toml', 'Cargo.lock'):
        shutil.copy(HERE / f, d / f)
    text = (HERE / 'src/main.rs').read_text()
    assert text.count(edit[0]) == 1
    (d / 'src/main.rs').write_text(text.replace(edit[0], edit[1]))
    return d / 'Cargo.toml'


def probe(units, name='packet'):
    out = ROOT / 'work/re008-nested-qc-cgu' / ('%s-cgu%d' % (name, units))
    env = dict(os.environ, CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units),
               RUSTFLAGS='-C link-arg=-Wl,--emit-relocs', CARGO_TARGET_DIR=str(out))
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-q',
                    '--manifest-path', str(manifest_dir(name, VARIANTS[name]))], check=True, env=env)
    D.SYMBOL_PART = R.SYMBOL_PART
    sym, va, body, relocs = D.function_and_relocations((out / 'release' / 'qc-decide').read_bytes())
    tgt = R.target_body()
    masked = set(o for r in relocs for o in range(r['offset'], r['offset'] + 4))
    prefix = 0
    while prefix < min(len(body), len(tgt)) and (prefix in masked or body[prefix] == tgt[prefix]):
        prefix += 1
    a, b = norm(body, 0), norm(tgt, R.START)
    lead = 0
    while lead < min(len(a), len(b)) and a[lead] == b[lead]:
        lead += 1
    import difflib
    same = sum(m.size for m in difflib.SequenceMatcher(None, a, b, autojunk=False).get_matching_blocks())
    print('%s codegen-units %d: %d B (target %d B); raw equal prefix outside relocation fields %d B; '
          'normalized instructions: leading equal %d, matched %d of %d source / %d target; relocations %d'
          % (name, units, len(body), len(tgt), prefix, lead, same, len(a), len(b), len(relocs)))


if __name__ == '__main__':
    for name in VARIANTS:
        for units in (16, 1):
            probe(units, name)
