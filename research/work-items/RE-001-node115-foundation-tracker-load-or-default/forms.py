"""Round 6: rebuild source forms of load_or_default and print every compare.py target per form (forms.log).

    python3 -B research/work-items/RE-001-node115-foundation-tracker-load-or-default/forms.py NAME[@UNITS]...
    python3 -B .../forms.py --markers NAME...   # alloca and lifetime lines of the out-of-line (gossip) instance

Run from the repository root. Each form is applied to the plain temporary form of base/src/file_mod_time_tracker.rs
(the cfg(feature = "named-result") switch removed); @UNITS changes the harness codegen-units. compare.py builds into
work/tld-form-NAME (removed afterwards); --markers builds LLVM IR into work/tld-ir-NAME. The file and Cargo.toml are
restored afterwards. Static only; nothing is executed. Output per target: (our length, differing lines, accepted).
"""
import re, shutil, subprocess, sys
from pathlib import Path
P = Path('research/work-items/RE-001-node115-foundation-tracker-load-or-default')
SRC = P / 'base/src/file_mod_time_tracker.rs'
CURRENT = SRC.read_text(encoding="utf-8")
SWITCH = CURRENT[CURRENT.index('        macro_rules! fallback {'):CURRENT.index('            loaded.unwrap_or_else(fallback!())\n        }\n') + len('            loaded.unwrap_or_else(fallback!())\n        }\n')]
PLAIN = """        Self::load(file.path).unwrap_or_else(move |error| {
            report(LogFields::default(), format_args!("{}", LimitedDisplay(format_args!(
                "could not load file, using default value. Error: {error}"))));
            Self { path: copy, value: default(), checks, error: Some(error), modified: NaiveDateTime::default() }
        })
"""
ORIG = CURRENT.replace(SWITCH, PLAIN)

NOTFILE_OLD = """        if !is_file(&file.path) {
            let value = default();
            if create {
                let _ = node115_base::build_mode::cached_arguments();
                write_to_file(&value, &file.path).unwrap();
            } else {
                let _ = node115_base::build_mode::cached_arguments();
            }
            return Self { path: file.path, value, checks: Cadence::new(5.0), error: None, modified: NaiveDateTime::default() };
        }
"""
V = {
    'base': [],
    'fnonce': [('default: impl Fn() -> T', 'default: impl FnOnce() -> T')],
    'valuefirst': [("""            report(LogFields::default(), format_args!("{}", LimitedDisplay(format_args!(
                "could not load file, using default value. Error: {error}"))));
            Self { path: copy, value: default(), checks,""", """            let value = default();
            report(LogFields::default(), format_args!("{}", LimitedDisplay(format_args!(
                "could not load file, using default value. Error: {error}"))));
            Self { path: copy, value, checks,""")],
    'letloaded': [(NOTFILE_OLD, '        let loaded;\n' + NOTFILE_OLD), ('        Self::load(file.path).unwrap_or_else', '        loaded = Self::load(file.path);\n        loaded.unwrap_or_else')],
    'letvalue': [(NOTFILE_OLD, NOTFILE_OLD.replace('            let value = default();\n', '            value = default();\n')),
                 ('        let create = file.create;\n', '        let create = file.create;\n        let value;\n')],
    'thisstruct': [(NOTFILE_OLD, """        if !is_file(&file.path) {
            let this = Self { path: file.path, value: default(), checks: Cadence::new(5.0), error: None, modified: NaiveDateTime::default() };
            if create {
                let _ = node115_base::build_mode::cached_arguments();
                write_to_file(&this.value, &this.path).unwrap();
            } else {
                let _ = node115_base::build_mode::cached_arguments();
            }
            return this;
        }
""")],
    'createif': [(NOTFILE_OLD, """        if !is_file(&file.path) {
            let value = default();
            let _ = node115_base::build_mode::cached_arguments();
            if create {
                write_to_file(&value, &file.path).unwrap();
            }
            return Self { path: file.path, value, checks: Cadence::new(5.0), error: None, modified: NaiveDateTime::default() };
        }
""")],
}

TAIL_OLD = """        let copy = file.path.clone();
        // Built before the load and moved into the fallback: this is what puts the interval and gate stores right
        // after the path in the error route of 0x57d1dc0.
        let checks = Cadence::new(5.0);
        Self::load(file.path).unwrap_or_else(move |error| {
            report(LogFields::default(), format_args!("{}", LimitedDisplay(format_args!(
                "could not load file, using default value. Error: {error}"))));
            Self { path: copy, value: default(), checks, error: Some(error), modified: NaiveDateTime::default() }
        })
"""
NF_BODY = NOTFILE_OLD[NOTFILE_OLD.index('{') + 2:NOTFILE_OLD.rindex('}')].replace('            return Self', '            Self').replace('NaiveDateTime::default() };', 'NaiveDateTime::default() }')
TAIL_BODY = TAIL_OLD.replace('\n        ', '\n            ').replace('        let copy', '            let copy', 1)
V['letloadedtop'] = [('        let create = file.create;\n', '        let loaded;\n        let create = file.create;\n'),
                     ('        Self::load(file.path).unwrap_or_else', '        loaded = Self::load(file.path);\n        loaded.unwrap_or_else')]
V['letloadedmid'] = [('        let copy = file.path.clone();\n', '        let loaded;\n        let copy = file.path.clone();\n'),
                     ('        Self::load(file.path).unwrap_or_else', '        loaded = Self::load(file.path);\n        loaded.unwrap_or_else')]
V['ifelse'] = [(NOTFILE_OLD + TAIL_OLD, '        if is_file(&file.path) {\n' + TAIL_BODY + '        } else {\n' + NF_BODY + '        }\n')]
V['ifnotelse'] = [(NOTFILE_OLD + TAIL_OLD, '        if !is_file(&file.path) {\n' + NF_BODY + '        } else {\n' + TAIL_BODY + '        }\n')]
V['checkstop'] = [('        let create = file.create;\n', '        let create = file.create;\n        let checks = Cadence::new(5.0);\n'),
                  ('            return Self { path: file.path, value, checks: Cadence::new(5.0),', '            return Self { path: file.path, value, checks,'),
                  ('        let checks = Cadence::new(5.0);\n        Self::load', '        Self::load')]

V['letres'] = [('        Self::load(file.path).unwrap_or_else', '        let loaded = Self::load(file.path);\n        loaded.unwrap_or_else')]
V['letloadedlate'] = [('        Self::load(file.path).unwrap_or_else', '        let loaded;\n        loaded = Self::load(file.path);\n        loaded.unwrap_or_else')]
V['letres2'] = [('        let checks = Cadence::new(5.0);\n        Self::load(file.path).unwrap_or_else', '        let loaded = Self::load(file.path);\n        let checks = Cadence::new(5.0);\n        loaded.unwrap_or_else')]
V['letloadedcopy'] = [('        let copy = file.path.clone();\n', '        let copy;\n        let loaded;\n        copy = file.path.clone();\n'),
                     ('        Self::load(file.path).unwrap_or_else', '        loaded = Self::load(file.path);\n        loaded.unwrap_or_else')]


def run(name):
    text = ORIG
    shape, _, units = name.partition('@')
    toml = P / 'harness/Cargo.toml'
    torig = toml.read_text(encoding="utf-8")
    if units:
        toml.write_text(torig.replace('codegen-units = 16', f'codegen-units = {units}'), encoding="utf-8")
    for old, new in V[shape]:
        assert text.count(old) == 1, (name, old[:40])
        text = text.replace(old, new)
    SRC.write_text(text, encoding="utf-8")
    work = Path(f'work/tld-form-{name}')
    if work.exists():
        shutil.rmtree(work)
    try:
        r = subprocess.run([sys.executable, '-B', str(P / 'compare.py'), str(work)], capture_output=True, text=True)
    finally:
        SRC.write_text(CURRENT, encoding="utf-8")
        toml.write_text(torig, encoding="utf-8")
    shutil.rmtree(work, ignore_errors=True)
    print(f'== {name}')
    for line in r.stdout.splitlines():
        if line.startswith('0x'):
            print(' ', line.split(' ')[0], end=' ')
        elif 'node ' in line and '| ours' in line:
            m = re.search(r'ours \S+ (\d+) B .*differing normalized lines (\d+).*accepted (\w+)', line)
            print(m.groups() if m else line)
    if r.returncode:
        print(r.stderr[-2000:])


if sys.argv[1:2] == ['--markers']:
    import os
    for name in sys.argv[2:]:
        text = ORIG
        for old, new in V[name]:
            text = text.replace(old, new)
        SRC.write_text(text, encoding="utf-8")
        target = Path(f'work/tld-ir-{name}').resolve()
        env = dict(os.environ, CARGO_TARGET_DIR=str(target))
        try:
            subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--bin', 'tracker-harness', '--',
                            '--emit=llvm-ir,link'], cwd=P / 'harness', env=env, capture_output=True, check=True)
        finally:
            SRC.write_text(CURRENT, encoding="utf-8")
        print('==', name)
        for ll in sorted((target / 'release/deps').glob('tracker_harness-*.ll')):
            for body in re.findall(r'^define [^\n]*15load_or_default17h.*?^}', ll.read_text(encoding="utf-8"), re.S | re.M):
                if 'FileModTimeTracker$LT$T$GT$4load17h' not in body:
                    continue
                for line in body.splitlines():
                    if re.search(r'= alloca|llvm\.lifetime|invoke void @"_ZN4base21file_mod_time_tracker27FileModTimeTracker\$LT\$T\$GT\$4load', line):
                        line = re.sub(r'\(ptr noalias noundef nonnull sret.*', '(sret ...)', line.strip())
                        print('   ', re.sub(r', !noalias !\d+', '', line))
        shutil.rmtree(target, ignore_errors=True)
    sys.exit()
if sys.argv[1:2] == ['--show']:
    for old, new in V[sys.argv[2]]:
        print(new)
    sys.exit()
for n in sys.argv[1:]:
    run(n)
