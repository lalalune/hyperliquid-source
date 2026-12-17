"""Compare a rebuilt BlockReader::point with #115 0x2698f40..0x26990ca (static disassembly only)."""
import difflib, glob, os, re, subprocess, sys

TARGET = 'artifacts/node/115/hl-node'
START, END = 0x2698F40, 0x26990CA
PAT = '11BlockReader5point17'


def norm(lines):
    out = []
    for line in lines:
        m = re.match(r'^\s*[0-9a-f]+:\t(.*)$', line)
        if not m:
            continue
        s = re.sub(r'#.*', '', m.group(1))
        s = re.sub(r'<[^>]*>', '', s)
        s = re.sub(r'[ \t]+', ' ', s).strip()
        s = re.sub(r'^(j[a-z]+|call) (0x)?[0-9a-f]+$', r'\1 X', s)
        s = re.sub(r'rip\+0x[0-9a-f]+', 'rip+X', s)
        out.append(s)
    return out


def objdump(args):
    return subprocess.run(['objdump', '-d', '-M', 'intel', '--no-show-raw-insn'] + args,
                          capture_output=True, text=True, check=True).stdout.splitlines()


def main():
    deps, label = sys.argv[1], sys.argv[2]
    t = norm(objdump(['--start-address=%#x' % START, '--stop-address=%#x' % END, TARGET]))
    hits = []
    for o in sorted(glob.glob(os.path.join(deps, '*.rcgu.o.rcgu.o'))):
        r = subprocess.run(['readelf', '-SW', o], capture_output=True, text=True)
        for sec in re.findall(r'\s(\.text\.\S*' + PAT + r'\S*)', r.stdout):
            hits.append((o, sec))
    if len(hits) != 1:
        print(label, 'point sections found:', len(hits))
        return 1
    o, sec = hits[0]
    raw = objdump(['-j', sec, o])
    calls = [l.split()[-1] for l in subprocess.run(['objdump', '-dr', '-j', sec, o], capture_output=True,
             text=True).stdout.splitlines() if 'R_X86_64' in l]
    size = int(subprocess.run(['readelf', '-SW', o], capture_output=True, text=True).stdout.split(sec)[1].split()[3], 16)
    m = norm(raw)
    sm = difflib.SequenceMatcher(None, t, m, autojunk=False)
    same = sum(b.size for b in sm.get_matching_blocks())
    diff = [l for l in difflib.unified_diff(t, m, lineterm='', n=0) if l[:1] in '+-' and l[:3] not in ('+++', '---')]
    print('%s: model %d B, target %d B; normalized insns model %d target %d; matching %d; diff lines %d'
          % (label, size, END - START, len(m), len(t), same, len(diff)))
    print('%s relocations: %s' % (label, ' '.join(re.sub(r'17h[0-9a-f]{16}E.*', '', c)[-40:] for c in calls)))
    rel = subprocess.run(['objdump', '-dr', '-j', sec, o], capture_output=True, text=True).stdout.splitlines()
    first = next(l.split()[1:] for l in rel if 'R_X86_64' in l)
    setup = []
    for l in m:
        if l.startswith('call'):
            break
        if l.startswith(('push', 'sub rsp')):
            continue
        setup.append(l)
    print('%s first call: %s %s' % (label, first[0], re.sub(r'17h[0-9a-f]{16}E.*', '', first[1])[-48:]))
    print('%s argument setup before it: %s' % (label, ' | '.join(setup)))
    for l in diff:
        print('  ' + l)
    return 0


sys.exit(main())
