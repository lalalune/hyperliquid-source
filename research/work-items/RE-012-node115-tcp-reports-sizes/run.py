"""RE-012 #3911: rebuild the frame-read, chunk-write and greeting-write packets with and without the net-utils
tcp-reports feature and count, per poll, the calls to Compression::record and to the std clock (Timespec::now,
sub_timespec); count the same calls in the #115 polls.
Run from the repository root: python3 research/work-items/RE-012-node115-tcp-reports-sizes/run.py WORKDIR
  or: run.py --count BINARY   (counts the same calls in the read and write polls of an already built driver)
Needs rustc 1.95.0 (cargo +1.95.0) with the crates cached (offline), binutils, artifacts/node/115/hl-node.
"""
import os, re, shutil, subprocess, sys
ROOT = os.getcwd()
WORK = os.path.abspath(sys.argv[-1])
PKT = {'frame-read': 'frames', 'chunk-write': 'chunks', 'greeting-write': 'greeting-write'}
POLLS = ['FrameRead<S>::read_bytes::{{closure}}', 'TcpRead<S>::read_bytes::{{closure}}', 'Stream<S>::write_timed::{{closure}}',
         'Stream<S>::write_body::{{closure}}', 'Client::write::{{closure}}']
KEYS = ('Compression::record', 'Timespec>::now', 'sub_timespec', 'timeout()')
def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)
def prepare(name, reports):
    src = os.path.join(ROOT, 'research/work-items/RE-012-node115-' + name)
    dst = os.path.join(WORK, name + ('-reports' if reports else '-base'))
    shutil.rmtree(dst, ignore_errors=True)
    shutil.copytree(src, dst)
    p = os.path.join(dst, 'Cargo.toml')
    s = open(p).read().replace('../../../src/', ROOT + '/src/')
    if reports:
        s = s.replace('features = ["tcp-client", "channels"]', 'features = ["tcp-client", "channels", "tcp-reports"]')
        line = 'serde_json = { path = "' + ROOT + '/src/global-constants/vendor/serde_json-1.0.152" }'
        if '[patch.crates-io]' in s:
            s = s.replace('[patch.crates-io]', '[patch.crates-io]\n' + line, 1)
        else:
            s += '\n[patch.crates-io]\n' + line + '\n'
    open(p, 'w').write(s)
    return dst
def counts(b, a, n, byaddr, rel):
    d = run(['objdump', '-d', '--no-show-raw-insn', '--start-address=%d' % a, '--stop-address=%d' % (a + n), b]).stdout
    c = dict.fromkeys(KEYS, 0)
    for l in d.splitlines():
        m = re.search(r'call\s+([0-9a-f]+) <', l)
        t = int(m.group(1), 16) if m else None
        m2 = re.search(r'call\s+\*0x[0-9a-f]+\(%rip\)\s+. ([0-9a-f]+)', l)
        if m2: t = rel.get(int(m2.group(1), 16))
        if t is None: continue
        nm = byaddr.get(t, '')
        for k in KEYS[:3]:
            if k in nm: c[k] += 1
        if nm == 'tokio::time::timeout::timeout': c['timeout()'] += 1
    return c
def fmt(c):
    return 'record=%d now=%d sub_timespec=%d timeout()=%d' % (c['Compression::record'], c['Timespec>::now'], c['sub_timespec'], c['timeout()'])
def rebuilt(b):
    syms = {}
    for l in run(['nm', '-S', '-C', b]).stdout.splitlines():
        p = l.split(' ', 3)
        if len(p) == 4 and p[2] in ('t', 'T') and p[0] and p[1]:
            syms.setdefault(p[3], (int(p[0], 16), int(p[1], 16)))
    byaddr = {a: k for k, (a, s) in syms.items()}
    rel = {}
    for l in run(['readelf', '-rW', b]).stdout.splitlines():
        q = l.split()
        if len(q) >= 4 and re.fullmatch('[0-9a-f]{16}', q[0]) and 'RELATIVE' in q[2]:
            rel[int(q[0], 16)] = int(q[3], 16)
    for pat in POLLS:
        for k, (a, s) in sorted(syms.items()):
            if k.startswith('net_utils::') and k.endswith(pat):
                print('  %5d %s %s' % (s, k, fmt(counts(b, a, s, byaddr, rel))))
if sys.argv[1] == '--count':
    rebuilt(sys.argv[2])
    sys.exit(0)
os.makedirs(WORK, exist_ok=True)
for name, binname in PKT.items():
    for reports in (False, True):
        dst = prepare(name, reports)
        tgt = dst + '-target'
        env = dict(os.environ, CARGO_TARGET_DIR=tgt)
        r = run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--manifest-path', dst + '/Cargo.toml'], env=env)
        print('== %s tcp-reports=%s build exit %d' % (name, 'on' if reports else 'off', r.returncode))
        if r.returncode:
            print(r.stderr[-800:]); sys.exit(1)
        rebuilt(os.path.join(tgt, 'release', binname))
B = os.path.join(ROOT, 'artifacts/node/115/hl-node')
NOW, SUB, SLOT = 0x5c842e0, 0x5c84210, 0x64e7798
print('== node 115 (Timespec::now 0x5c842e0, sub_timespec 0x5c84210, observer slot 0x64e7798)')
for a, n, role in ((0x5ab4390, 6077, 'RPC frame read poll'), (0x2b788e0, 5454, 'listener frame read poll'),
                   (0x5ab5be0, 4348, 'client frame write poll'), (0x2b7a290, 4755, 'listener write poll'),
                   (0x5ab2e60, 3053, 'client write poll')):
    d = run(['objdump', '-d', '--no-show-raw-insn', '--start-address=%d' % a, '--stop-address=%d' % (a + n), B]).stdout
    now = len(re.findall(r'call\s+%x ' % NOW, d)); sub = len(re.findall(r'call\s+%x ' % SUB, d))
    obs = d.count('%x' % SLOT)
    print('  %5d %s %s record=%d now=%d sub_timespec=%d' % (n, hex(a), role, obs, now, sub))
