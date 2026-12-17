import os, re, shutil, subprocess, sys, tempfile

PKT = 'research/work-items/RE-009-i3910-storage-residual-rebuilds'
NOUNWIND = 'std::hint::black_box(x);'
PANIC = '    if x == 7 {\n        panic!("close");\n    }'
DROP_IMPL = "impl Drop for Db {\n    fn drop(&mut self) {\n        close(self.w[0]);\n    }\n}\n"
STUB = 'pub mod ballast {\n    pub fn run(n: u64) -> usize {\n        n as usize\n    }\n}\n'


def drop_ballast(src):
    i = src.index('pub mod ballast {')
    j = src.index('pub use hub::build_map;')
    return src[:i] + STUB + src[j:]


def one_module(src):
    db = src[src.index('pub mod db {\n') + len('pub mod db {\n'):src.index('\n}\n\npub mod hub')]
    i = src.index('#[inline(never)]\npub fn build_map')
    j = src.index('\n}\n\npub use db::Ctx;')
    hub = src[i:j]
    head = src[:src.index('pub mod db {')]
    return head + 'use std::collections::BTreeMap;\n' + db + '\n' + hub + '\n' + STUB


VARIANTS = [
    ('baseline', None, None),
    ('value-drop-nounwind', lambda s: s.replace(PANIC, '    ' + NOUNWIND), None),
    ('no-drop-impl', lambda s: s.replace(DROP_IMPL, ''), None),
    ('one-module-no-ballast', one_module, None),
    ('modules-no-ballast', drop_ballast, None),
    ('main-crate-cgu16', None, lambda t: t.replace('overflow-checks = true\ncodegen-units = 1\n', 'overflow-checks = true\ncodegen-units = 16\n')),
]

def main():
    tgt = sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp(prefix='ctl-target.')
    root = tempfile.mkdtemp(prefix='ctl-src.')
    for name, lib_edit, toml_edit in VARIANTS:
        d = os.path.join(root, name)
        shutil.copytree(os.path.join(PKT, 'harness'), d, ignore=shutil.ignore_patterns('work', 'target'))
        lib = os.path.join(d, 'btmap/src/lib.rs')
        toml = os.path.join(d, 'Cargo.toml')
        if lib_edit:
            old = open(lib).read()
            new = lib_edit(old)
            assert new != old, name
            open(lib, 'w').write(new)
        if toml_edit:
            old = open(toml).read()
            new = toml_edit(old)
            assert new != old, name
            open(toml, 'w').write(new)
        t = os.path.join(tgt, name)
        print('$ variant', name, '(lib edit:', bool(lib_edit), 'toml edit:', bool(toml_edit), ')', flush=True)
        r = subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked'], cwd=d,
                           env=dict(os.environ, CARGO_TARGET_DIR=t), capture_output=True, text=True)
        print('  build exit', r.returncode, r.stderr.strip().splitlines()[-1] if r.stderr.strip() else '')
        if r.returncode:
            print(r.stderr[-2000:])
            continue
        report(os.path.join(t, 'release', 'hl_resid_probe'))


def syms(b):
    out = subprocess.run(['nm', '-S', '--defined-only', b], capture_output=True, text=True).stdout
    res = dict()
    for line in out.splitlines():
        parts = line.split(' ', 3)
        if len(parts) == 4:
            res[int(parts[0], 16)] = (int(parts[1], 16), parts[3])
    return res


CALL = re.compile(r'(?:call|jmp)[ ]+([0-9a-f]+) <')


def callees(b, start, size, table):
    dis = subprocess.run(['objdump', '-d', '--no-show-raw-insn', '--start-address=%d' % start,
                          '--stop-address=%d' % (start + size), b], capture_output=True, text=True).stdout
    seen = []
    for m in CALL.finditer(dis):
        a = int(m.group(1), 16)
        if a in table and a != start and a not in seen:
            seen.append(a)
    return seen


def shape(b, start, size):
    import hashlib
    dis = subprocess.run(['objdump', '-d', '--no-show-raw-insn', '-M', 'intel', '--start-address=%d' % start,
                          '--stop-address=%d' % (start + size), b], capture_output=True, text=True).stdout
    lines = []
    for line in dis.splitlines():
        if ':\t' not in line:
            continue
        ins = line.split(':\t', 1)[1]
        ins = re.sub(r'<[^>]*>', '', ins)
        ins = re.sub(r'[ ]+[\x23].*$', '', ins)
        ins = re.sub(r'rip\+0x[0-9a-f]+', 'rip+N', ins)
        ins = re.sub(r'^(call|j[a-z]+) +[0-9a-f]+', lambda m: m.group(1) + ' N', ins.strip())
        lines.append(ins.strip())
    return '%d-insn/%s' % (len(lines), hashlib.sha256('\n'.join(lines).encode()).hexdigest()[:12])


def report(b):
    table = syms(b)
    for r in sorted(a for a, v in table.items() if '9build_map17h' in v[1]):
        print('  build_map %d B' % table[r][0])
        for a in callees(b, r, table[r][0], table):
            sz, n = table[a]
            print('    callee %d B shape %s %s' % (sz, shape(b, a, sz), n[:110]))
            if 'BTreeMap' in n and 'from_iter' in n:
                for a2 in callees(b, a, sz, table):
                    print('      from_iter callee %d B %s' % (table[a2][0], table[a2][1][:100]))
    for a, (sz, n) in sorted(table.items()):
        if 'tokio' in n and ('set_stage' in n or 'Guard' in n) and 'poll_future' in n or ('tokio' in n and 'set_stage' in n):
            print('  tokio %d B %s' % (sz, n[:120]))

main()
