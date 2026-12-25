import difflib, os, re, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = ROOT / 'artifacts/node/115/hl-node'
POLL = (0x2a225c0, 3471)
SYM = r'EthServer\$GT\$12estimate_gas28_.*closure.*17h'
VARIANTS = [(n, f, c, 'harness') for n, f, c in [('model', [], None), ('no_early_exit', ['no_early_exit'], None), ('one_acquire_user', ['one_acquire_user'], None), ('consume_overrides', ['consume_overrides'], None)] + [('model cgu %d' % n, [], n) for n in (1, 4, 8, 12, 24)]]
VARIANTS += [('harness2 cgu 4', [], 4, 'harness2'), ('harness2 cgu 16', [], 16, 'harness2'), ('h2 question_tail 4', ['question_tail'], 4, 'harness2')]
VARIANTS += [('harness3 dep cgu 4', [], None, 'harness3')]
HELPERS = [(0x29ef890, 213, r'ptr64drop_in_place\$LT\$alloy_rpc_types_eth\.\.state\.\.AccountOverride\$GT\$'), (0x29ebee0, 288, r'ptr313drop_in_place\$LT\$\$LP\$alloy_rpc_types_eth\.\.transaction'), (0x29e9670, 224, r'ptr241drop_in_place\$LT\$core\.\.option\.\.Option\$LT\$std\.\.collections\.\.hash\.\.map\.\.HashMap\$LT\$alloy_primitives\.\.bits\.\.address\.\.Address')]
FLAG = re.compile(r'^(mov|cmp)\s+(BYTE|WORD|DWORD) PTR \[rbx\+0x(42[0-2]|89[89a-c])\],0x[0-9a-f]+$')


def dis(binary, start, size):
    out = subprocess.run(['objdump', '-d', '--no-show-raw-insn', '-M', 'intel', '--start-address=%d' % start,
                          '--stop-address=%d' % (start + size), str(binary)], capture_output=True, text=True, check=True).stdout
    lines = []
    for line in out.splitlines():
        m = re.match(r'\s*([0-9a-f]+):\s+(.*)', line)
        if not m:
            continue
        t = re.sub(r'<[^>]*>', '', m.group(2))
        t = re.sub(r'\x23.*', '', t)
        t = re.sub(r'\b(call|jmp|j[a-z]+)\s+[0-9a-f]+\b', r'\1 X', t)
        t = re.sub(r'rip[+-]0x[0-9a-f]+', 'rip+X', t)
        lines.append(t.strip())
    return lines


def symbol(binary):
    out = subprocess.run(['nm', '-S', str(binary)], capture_output=True, text=True, check=True).stdout
    hits = [l.split() for l in out.splitlines() if re.search(SYM, l) and 'drop_in_place' not in l]
    assert len(hits) == 1, hits
    return int(hits[0][0], 16), int(hits[0][1], 16)


def callers(binary, targets):
    import numpy as np
    out = subprocess.run(['objdump', '-h', str(binary)], capture_output=True, text=True, check=True).stdout
    row = [l.split() for l in out.splitlines() if len(l.split()) > 5 and l.split()[1] == '.text'][0]
    size, vma, off = int(row[2], 16), int(row[3], 16), int(row[5], 16)
    with open(binary, 'rb') as f:
        f.seek(off)
        data = np.frombuffer(f.read(size), dtype=np.uint8)
    idx = np.nonzero(data[:-4] == 0xe8)[0]
    rel = data[idx + 1].astype(np.int64) | (data[idx + 2].astype(np.int64) << 8) | (data[idx + 3].astype(np.int64) << 16) | (data[idx + 4].astype(np.int64) << 24)
    rel = np.where(rel >= 2 ** 31, rel - 2 ** 32, rel)
    dest = idx + vma + 5 + rel
    for t in targets:
        sites = [int(x) + vma for x in idx[dest == t]]
        print('direct e8 calls to 0x%x: %d (%s)' % (t, len(sites), ' '.join('%x' % x for x in sites)))


def main():
    tdir = Path(os.environ.get('CARGO_TARGET_DIR') or (Path(os.environ.get('TMPDIR', '/tmp')) / 'egp-target'))
    callers(TARGET, [0x2a04070, 0x29ef890, 0x29e9670])
    want = dis(TARGET, *POLL)
    print('target state-0 flag clear:', [l for l in want[:60] if '0x899' in l])
    print('target 0x%x size %d insns %d frame %s' % (POLL[0], POLL[1], len(want), want[6]))
    want_flags = [l for l in want if FLAG.match(l)]
    print("target drop-flag ops:", " ; ".join(want_flags))
    for name, feats, cgu, hdir in VARIANTS:
        cmd = ['cargo', '+1.95.0', 'build', '--release', '--offline', '--bin', 'egp']
        if feats:
            cmd += ['--features', ','.join(feats)]
        env = dict(os.environ, CARGO_TARGET_DIR=str(tdir), CARGO_INCREMENTAL='0')
        if cgu:
            env['CARGO_PROFILE_RELEASE_CODEGEN_UNITS'] = str(cgu)
        subprocess.run(cmd, cwd=HERE / hdir, env=env, check=True, capture_output=True)
        start, size = symbol(tdir / 'release/egp')
        tables = subprocess.run(['nm', '-S', '-C', str(tdir / 'release/egp')], capture_output=True, text=True).stdout
        tables = sorted(int(l.split()[1], 16) for l in tables.splitlines() if 'RawTable<T,A> as core::ops::drop::Drop' in l)
        got = dis(tdir / 'release/egp', start, size)
        diff = [d for d in difflib.unified_diff(want, got, lineterm='', n=0) if d[:1] in '+-' and d[:3] not in ('+++', '---')]
        lead = next((i for i, (a, b) in enumerate(zip(want, got)) if a != b), min(len(want), len(got)))
        print('%-17s size %4d insns %3d frame %-16s leading equal insns %3d normalized diff lines %4d RawTable::drop sizes %s' % (name, size, len(got), got[6], lead, len(diff), tables))
        if hdir in ('harness2', 'harness3'):
            got_flags = [l for l in got if FLAG.match(l)]
            print('    drop-flag ops equal to target: %s (%d vs %d ops)' % (got_flags == want_flags, len(got_flags), len(want_flags)))
            if (cgu == 4 or hdir == 'harness3') and not feats:
                syms = subprocess.run(['nm', '-S', str(tdir / 'release/egp')], capture_output=True, text=True, check=True).stdout.split(chr(10))
                for addr, n, pat in HELPERS:
                    hits = [l.split() for l in syms if len(l.split()) == 4 and re.search(pat, l.split()[3])]
                    for a, sz, _t, sym in hits:
                        d = [x for x in difflib.unified_diff(dis(TARGET, addr, n), dis(tdir / 'release/egp', int(a, 16), int(sz, 16)), lineterm='', n=0) if x[:1] in '+-' and x[:3] not in ('+++', '---')]
                        print('    helper 0x%x (%d B) vs model %s size %d: %d normalized diff lines' % (addr, n, sym[:60], int(sz, 16), len(d)))


if __name__ == '__main__':
    sys.exit(main())
