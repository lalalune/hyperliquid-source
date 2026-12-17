import os, re, shutil, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, 'harness', 'src')
MID = '        Disabled,\n        Daily(DailyLiner),\n        Pending,\n'
LAST = '        Disabled,\n        Pending,\n        Daily(DailyLiner),\n'


def data_last(lib, main):
    assert MID in lib
    return lib.replace(MID, LAST), main


def option_writer(lib, main):
    i = lib.index('    pub enum Writer {')
    j = lib.index('    pub struct Route')
    lib = lib[:i] + lib[j:]
    lib = lib.replace('pub writer: Writer,', 'pub writer: Option<DailyLiner>,')
    return lib, main.replace('routes::Writer::Disabled', 'None')


def bin_only(lib, main):
    body = lib.split('\n', 1)[1]
    main = main.replace('use rt::{dbm, routes};\n', body)
    return None, main


VARIANTS = [('baseline', None), ('writer-data-variant-last', data_last),
            ('writer-option', option_writer), ('bin-crate-only', bin_only)]


def main():
    out = os.path.abspath(sys.argv[1])
    lib_p, main_p = os.path.join(SRC, 'lib.rs'), os.path.join(SRC, 'main.rs')
    lib0, main0 = open(lib_p).read(), open(main_p).read()
    try:
        for name, edit in VARIANTS:
            lib, main = (lib0, main0) if edit is None else edit(lib0, main0)
            if lib is None:
                os.remove(lib_p)
            else:
                open(lib_p, 'w').write(lib)
            open(main_p, 'w').write(main)
            r = subprocess.run([sys.executable, '-B', os.path.join(HERE, 'compare.py'), '--build', os.path.join(out, name)],
                               capture_output=True, text=True)
            lines = r.stdout.splitlines()
            print('variant', name, 'exit', r.returncode)
            for line in lines[lines.index(next(x for x in lines if x.startswith('model'))):] if r.returncode == 0 else r.stderr.splitlines()[-5:]:
                if not line.startswith('  reloc'):
                    print('  ' + line)
    finally:
        open(lib_p, 'w').write(lib0)
        open(main_p, 'w').write(main0)


main()
