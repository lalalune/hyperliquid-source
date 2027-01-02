"""Narrowing evidence for SubAccountTracker modify at node 115 0x366b0d0 (issue 3925).

Default: target-side facts read from the node binary only (no build).
--rebuild: build harness/ in a fresh temp CARGO_TARGET_DIR and diff the rebuilt body.
--control: same build with check_len taking the error by value (expected: no site-2 leak).
"""
import difflib
import glob
import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA, SIZE = 0x366b0d0, 640
sys.path.insert(0, str(ROOT / 'tools'))
HASH = chr(35)


def norm(ins):
    ins = ins.split(HASH)[0].split('<')[0].strip().lower()
    for w in ('xmmword ptr', 'qword ptr', 'dword ptr', 'word ptr', 'byte ptr'):
        ins = ins.replace(w, '')
    ins = re.sub(r'\s+', ' ', ins)
    ins = re.sub(r' ?([,\[\]+-]) ?', r'\1', ins)
    ins = re.sub(r'^(call|j\w+) \S+', r'\1 X', ins)
    ins = re.sub(r'rip[+-]0x[0-9a-f]+', 'rip', ins)
    return ins.strip()


def objdump(args):
    out = subprocess.run(['objdump', '-d', '--no-show-raw-insn', '-M', 'intel'] + args,
                         capture_output=True, text=True, check=True).stdout
    return out.splitlines()


def target_insns():
    lines = objdump(['--start-address=%d' % VA, '--stop-address=%d' % (VA + SIZE), str(NODE)])
    return [(int(l.split(':')[0], 16), l.split(chr(9), 1)[1]) for l in lines
            if re.match(r'^ +[0-9a-f]+:', l) and chr(9) in l]


def err_sites(insns):
    """For each 0x158 tag store, the payload offsets stored to the same base within +-5 insns."""
    out = []
    for i, (_, ins) in enumerate(insns):
        m = re.search(r'word ptr \[(\w+)\],0x158$', ins.lower())
        if not m:
            continue
        base = m.group(1)
        near = ' '.join(x[1].lower() for x in insns[max(0, i - 5):i + 6])
        offs = sorted(set(re.findall(r'ptr \[' + base + r'\+(0x[0-9a-f]+)\],', near)))
        out.append(offs)
    return out


def facts():
    data = NODE.read_bytes()
    if not (hashlib.sha256(data).hexdigest() == SHA):
        raise AssertionError()
    print('node sha256', SHA)
    ins = target_insns()
    print('target 0x366b0d0 %d B, %d insns' % (SIZE, len(ins)))
    print('target 0x158 sites payload offsets:', err_sites(ins))
    import foundation_lsda_call_site as L
    S = {s['name']: s for s in L.parse_sections(data)}
    eh, g = S['.eh_frame'], S['.gcc_except_table']
    _, fdes = L.walk_eh_frame(data[eh['offset']:eh['offset'] + eh['size']], eh['va'])
    fde = [f for f in fdes if f['entry'] == VA][0]
    lsda = L.decode_lsda(data[g['offset']:g['offset'] + g['size']], fde['lsda']['value'], g['va'])
    iv = lambda v: int(v, 0) if isinstance(v, str) else v
    cs = [(hex(VA + iv(c['start_offset'])), iv(c['byte_length']), hex(VA + iv(c['landing_pad'])) if iv(c['landing_pad']) else 0)
          for c in lsda['call_sites']]
    print('target FDE size', fde['range'], 'LSDA call sites (start, len, pad):', cs)
    pads = sorted({c[2] for c in cs if c[2]})
    print('target distinct landing pads:', len(pads), pads)
    leak = objdump(['--start-address=%d' % 0x23784b1, '--stop-address=%d' % 0x23784d5, str(NODE)])
    leak = [norm(l.split(chr(9), 1)[1]) for l in leak if re.match(r'^ +[0-9a-f]+:', l) and chr(9) in l]
    print('target 0x23784b1 collect residual site:', leak)


def build(control):
    tmp = Path(tempfile.mkdtemp(prefix='i3925-modify-'))
    src = tmp / 'harness'
    shutil.copytree(PACKET / 'harness', src)
    if control:
        lib = src / 'base/src/lib.rs'
        t = lib.read_text()
        a = t.index('pub fn check_len')
        t = t[:a] + ('pub fn check_len<T: AsRef<[u8]>, E>(value: T, max: usize, err: E) -> Result<T, E> {' + chr(10)
                     + '    if value.as_ref().len() > max {' + chr(10) + '        return Err(err);' + chr(10)
                     + '    }' + chr(10) + '    Ok(value)' + chr(10) + '}' + chr(10))
        lib.write_text(t)
        sa = src / 'l1/src/sub_account.rs'
        sa.write_text(sa.read_text().replace('100, || L1Err::NameTooLong)', '100, L1Err::NameTooLong)'))
    cmd = ['cargo', '+1.95.0', 'build', '--locked', '--offline', '--release', '--target',
           'x86_64-unknown-linux-gnu', '--manifest-path', str(src / 'Cargo.toml')]
    env = dict(__import__('os').environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=str(tmp / 't'))
    print('$ RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR=<fresh temp>', ' '.join(cmd[:-1]), '<packet>/harness/Cargo.toml',
          '(control: check_len takes err by value)' if control else '')
    subprocess.run(cmd, env=env, check=True, capture_output=True)
    mine = []
    for o in sorted(glob.glob(str(tmp / 't/x86_64-unknown-linux-gnu/release/deps/hl_i3925_b1_bin-*.rcgu.o'))):
        f = False
        for line in objdump([o]):
            if line.endswith('>:'):
                f = 'modify_sub_account' in line
                continue
            if f and re.match(r'^ +[0-9a-f]+:', line) and chr(9) in line:
                mine.append(line.split(chr(9), 1)[1])
        if mine:
            break
    shutil.rmtree(tmp)
    return mine


def rebuild(control):
    mine = build(control)
    tgt = [x[1] for x in target_insns()]
    a, b = [norm(x) for x in mine], [norm(x) for x in tgt]
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    eq = sum(m.size for m in sm.get_matching_blocks())
    print('rebuilt insns %d, target insns %d, equal normalized insns %d' % (len(a), len(b), eq))
    print('rebuilt 0x158 sites payload offsets:', err_sites([(0, x) for x in mine]))
    ops = [o for o in sm.get_opcodes() if o[0] != 'equal']
    print('non-equal opcode groups:', len(ops))
    for o in ops:
        print(' ', o[0], a[o[1]:o[2]][:6], '||', b[o[3]:o[4]][:6])


if __name__ == '__main__':
    facts()
    if '--rebuild' in sys.argv:
        rebuild(False)
    if '--control' in sys.argv:
        rebuild(True)
