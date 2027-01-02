"""Write an edition 2021 copy of the lock module and the lock-worker crate root."""
from pathlib import Path

SRC = Path('src/node115-base/src')
ROOT = Path('research/work-items/RE-001-node115-foundation-lock-worker/lib.rs')


def replace(text, old, new):
    assert text.count(old) == 1, old
    return text.replace(old, new)


def nest(text, copies=1):
    """Edition 2021 has no let chains. Nest the second test of each pair."""
    for test, pad, call, last in [
            ('!violations.is_empty()', 12, 95, 'violations'),
            ('popped.map(|row| row.id) != Some(self.inner)', 16, 103, 'popped')]:
        s = ' '*pad
        head = f'{s}if {test}\n{s}    && let Some(n) = diagnostic!({call})\n{s}{{\n'
        tail = f'{s}        LimitedDisplay(&{last})\n{s}    );\n{s}}}\n'
        assert text.count(head) == text.count(tail) == copies, call
        text = text.replace(head, f'{s}if {test} {{ if let Some(n) = diagnostic!({call}) {{\n')
        text = text.replace(tail, tail[:-1]+' }\n')
    return text


def prepare(out, edits=()):
    """Edits specialize a second copy of `track`, added next to the original."""
    out = Path(out)
    source = (SRC/'lock_id.rs').read_text(encoding="utf-8")
    if edits:
        start = source.index('    #[track_caller]\n    fn track<')
        end = source.index('\n}', start)
        scope = source[start:end]
        for old, new in edits:
            scope = replace(scope, old, new)
        source = source[:end]+'\n'+scope+source[end:]
    (out/'lock_id.rs').write_text(nest(source, 2 if edits else 1), encoding="utf-8")
    (out/'lock_id').mkdir(exist_ok=True)
    for part in (SRC/'lock_id').glob('*.rs'):
        (out/'lock_id'/part.name).write_text(part.read_text(encoding="utf-8"), encoding="utf-8")
    lib = replace(ROOT.read_text(encoding="utf-8"), '../../../src/node115-base/src/lock_id.rs', 'lock_id.rs')
    (out/'lib.rs').write_text(lib.replace('../../../src/', str(Path('src').resolve())+'/'), encoding="utf-8")


if __name__ == '__main__':
    import sys
    prepare(sys.argv[1])
