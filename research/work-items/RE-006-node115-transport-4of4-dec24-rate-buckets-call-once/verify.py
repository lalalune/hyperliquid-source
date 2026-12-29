#!/usr/bin/env python3
"""Which spelling gives the constructor 0x4784130 of node #115 its caller Location, core/src/ops/function.rs 250:5?

  verify.py [--self-test] [--rebuild] [--write]     code, unwind record and Location of the chosen spelling
  verify.py --spellings                             compile the other spellings too and require spellings.tsv

The code and unwind checks are those of closure.py of RE-006-node115-transport-unwind-closure-dec24.
"""
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-unwind-closure-dec24'))
import closure  # noqa: E402

uc, require = closure.uc, closure.require
START, FIELD = 0x4784130, 528
WINDOWS = {START: 'rate-buckets'}
SOURCE = closure.WI / 'RE-012-i3911-rate-buckets-new-4784130/harness'

# The call in the source packet, and the format template that RE-006-i3911-transport-dec24-rate-window-placement corrected.
CALL = '''            source: Some(open_tracker(Spec {
                path: alert_config_path(),
                create: true,
            })),
'''
TEMPLATE = '"{}/file_mod_time_tracker/{}{}.json"', '"{}{}/file_mod_time_tracker/{}.json"'
SPEC = 'Spec { path: alert_config_path(), create: true }'
TRACKER = f'#[track_caller]\nfn alert_tracker() -> Source {{\n    open_tracker({SPEC})\n}}\n'
APPLY = 'fn apply<A, R>(f: impl FnOnce(A) -> R, a: A) -> R {\n    f(a)\n}\n'
INSIDE = f'fn with_spec<R>(f: impl FnOnce(Spec) -> R) -> R {{\n    f({SPEC})\n}}\n'
SPELLINGS = {  # name: (expression, items)
    'chosen': ('true.then(alert_tracker)', '#[inline]\n' + TRACKER),
    'direct call (source packet)': (f'Some(open_tracker({SPEC}))', ''),
    'chosen, without #[inline]': ('true.then(alert_tracker)', TRACKER),
    'helper called directly': ('Some(alert_tracker())', '#[inline]\n' + TRACKER),
    'Option::map(open_tracker)': (f'Some({SPEC}).map(open_tracker)', ''),
    'apply(open_tracker, spec)': (f'Some(apply(open_tracker, {SPEC}))', '#[inline]\n' + APPLY),
    'with_spec(open_tracker), #[inline]': ('Some(with_spec(open_tracker))', '#[inline]\n' + INSIDE),
    'with_spec(open_tracker), #[inline(always)]': ('Some(with_spec(open_tracker))', '#[inline(always)]\n' + INSIDE)}


def compile_spelling(name, out, env):
    probe = out / 'probe'
    shutil.copytree(SOURCE, probe)
    for manifest in (probe / 'Cargo.toml', probe / 'report/Cargo.toml'):
        text = manifest.read_text(encoding="utf-8")
        while '../../' in text:
            text = text.replace('../../', '../')
        manifest.write_text(text.replace('"../src/', f'"{closure.ROOT}/src/'), encoding="utf-8")
    expression, items = SPELLINGS[name]
    text = (probe / 'src/main.rs').read_text(encoding="utf-8")
    for old, new in ((CALL, f'            source: {expression},\n'), TEMPLATE,
                     ('impl RateBuckets {\n', items + '\nimpl RateBuckets {\n')):
        require(text.count(old) == 1, f'one {old!r} in main.rs')
        text = text.replace(old, new)
    (probe / 'src/main.rs').write_text(text, encoding="utf-8")
    return closure.cargo(probe, out / 'target', dict(env, RUSTFLAGS='-Csave-temps -Awarnings'))


def constructor(deps):
    """(object, section, offset, size) of the compiled constructor."""
    for path in sorted(deps.glob('rate_buckets_new_4784130-*.o')):
        data = path.read_bytes()
        if 'no-opt' in path.name or data[:4] != b'\x7fELF':
            continue
        obj = uc.Object(data)
        for names, section, offset, size in obj.functions():
            if any('11RateBuckets2ip' in n for n in names):
                return obj, section, offset, size
    raise ValueError('no compiled constructor')


def compiled_location(obj, section, offset, field):
    """[file below the crate folder, line, column] of the Location that a compiled field names."""
    _, symbol, addend = obj.relocations(section)[offset + field]
    _, _, home, value, _ = obj.syms[symbol]
    at = value + addend + 4
    _, name, extra = obj.relocations(home)[at]
    length, line, column = struct.unpack_from('<QII', obj.section(home), at + 8)
    _, _, text, base, _ = obj.syms[name]
    return [crate_path(obj.section(text)[base + extra:base + extra + length]), line, column]


def crate_path(raw):
    return raw.decode().partition('/library/')[2] or raw.decode()


def read(target, address, size):
    s = next(s for s in target.secs.values() if s['address'] and s['address'] <= address < s['address'] + s['size'])
    return target.data[s['offset'] + address - s['address']:][:size]


def node_location(target, field=FIELD):
    """The same of #115. The file pointer is the addend of a relative relocation in .rela.dyn."""
    to = START + field + 4 + struct.unpack('<i', target.body(START, target.fdes[START]['end'] - START)[field:field + 4])[0]
    table = target.secs['.rela.dyn']
    raw = target.data[table['offset']:table['offset'] + table['size']]
    file = next(a for r, info, a in struct.iter_unpack('<QQq', raw) if r == to and info == 8)
    length, line, column = struct.unpack('<QII', read(target, to + 8, 16))
    return [crate_path(read(target, file, length)), line, column]


def buckets(out, env):
    deps = compile_spelling('chosen', out, env)
    obj, section, offset, _ = constructor(deps)
    have = compiled_location(obj, section, offset, FIELD)
    require(have == json.loads((HERE / 'location.json').read_text(encoding="utf-8")), f'compiled Location {have}')
    return [deps]


def spellings():
    target = uc.load_target()
    code = target.body(START, target.fdes[START]['end'] - START)
    lines = ['spelling\tbytes\tcode\tcaller Location']
    for name in SPELLINGS:
        with tempfile.TemporaryDirectory(dir=closure.ROOT / 'work') as folder:
            out = Path(folder)
            (out / 'home').mkdir()
            obj, section, offset, size = constructor(compile_spelling(name, out, closure.environment(out / 'home')))
            body, fields = obj.body(section, offset, size)
            equal = size == len(code) and uc.same_code(body, fields, code)
            # In code of another size the field is at another offset: name every Location of function.rs or the program.
            found = set()
            for at, _ in fields:
                try:
                    found.add(tuple(compiled_location(obj, section, offset, at)))
                except (KeyError, IndexError, struct.error, UnicodeDecodeError, ValueError):
                    continue
            calls = sorted(f'{f}:{a}:{b}' if f.startswith('core/') else f for f, a, b in found
                           if f == 'core/src/ops/function.rs' or f.endswith('src/main.rs'))
        lines.append(f"{name}\t{size}\t{'equal' if equal else 'different'}\t{' '.join(calls) or 'none'}")
    return '\n'.join(lines) + '\n'


def main():
    if '--spellings' in sys.argv:
        table = spellings()
        if '--write' in sys.argv:
            (HERE / 'spellings.tsv').write_text(table, encoding="utf-8")
        require((HERE / 'spellings.tsv').read_text(encoding="utf-8") == table, f'spellings.tsv differs:\n{table}')
        print(table, end='')
        return 0
    status = closure.main(HERE, 'transport', WINDOWS, {'rate-buckets': buckets})
    target, want = uc.load_target(), json.loads((HERE / 'location.json').read_text(encoding="utf-8"))
    require(node_location(target) == want, 'Location of #115')
    print(f'caller Location at +{FIELD}: {want[0]}:{want[1]}:{want[2]} in #115 and in the build')
    if '--self-test' in sys.argv:
        for name, wrong in (('line', [want[0], want[1] ^ 1, want[2]]), ('column', [want[0], want[1], want[2] ^ 1]),
                            ('file', [want[0][:-1], want[1], want[2]])):
            require(node_location(target) != wrong, f'control accepted: Location {name}')
            print(f'control rejected: Location {name}')
    return status


if __name__ == '__main__':
    sys.exit(main())
