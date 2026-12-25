"""Compose the typed writer, the Entry8 scan and the owned array destructor in scratch sources."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
WORK = Path.cwd()/"research/work-items"


def replace(text, before, after):
    if text.count(before) != 1:
        raise ValueError(before)
    return text.replace(before, after)


def configure(out):
    sys.path.insert(0, str(WORK/"RE-009-i3910-forward-followup"))
    import project
    project.prepare(out)
    # Run the existing typed forwarder preparation before applying the block-specific changes.
    driver = out/"forward.py"
    body = driver.read_text()
    first = 'cp "$here"/{table,codec,tracker}.rs .'
    setup = f'    script=edit(script, {first!r}, {first!r}+\'\\ncp "$TRACKER" tracker.rs\')\n'
    body = replace(body, '    script+="""\npython3 -B "$project" src/projection.rs',
                   setup+'    script+="""\npython3 -B "$project" src/projection.rs')
    command = 'python3 -B "$PROJECTION" src "$CASE"'
    body = replace(body, command, '''python3 -B "$PROJECTION" src typed
python3 -B "$COMPOSE" --project src "$DESTRUCTOR"''')
    driver.write_text(body)

    base = (WORK/"RE-009-i3910-archive-cross/tracker.rs").read_text()
    entry = (WORK/"RE-009-i3910-entry8/entry.rs").read_text()
    expr = entry[entry.index('            let part = std::iter::once'):entry.index('            #[cfg(ctl_guard)]')]
    generic = replace(base, '            if let Some(l) = Self::key(rest) {',
                      expr+'            if let Some(l) = part {')
    # Only () is zero-sized among the three Part implementations. Its original suffix accepts exactly
    # the empty byte slice as Some(()). A separate path avoids constructing or dropping a Result.
    fixed = replace(generic, expr, '''            let part = if std::mem::size_of::<L>() == 0 {
                rest.is_empty().then(L::default)
            } else {
                '''+expr.strip().removeprefix("let part = ").removesuffix(";")+'''
            };
''')
    (out/"generic.rs").write_text(generic)
    (out/"fixed.rs").write_text(fixed)


def apply(folder, fixture):
    evm = folder/"evm.rs"
    evm.write_text(replace(evm.read_text(), 'pub system_txs: Vec<SystemTx>,',
                           'pub system_txs: crate::Entries<SystemTx>,'))
    code = fixture.read_text()
    entries = code[code.index("/// Keep element"):code.index("use rows::*;")]
    exercise = (HERE/"records.rs").read_text()
    boundary = 'impl<T: serde::Serialize> serde::Serialize for Entries<T>'
    with (folder/"probe.rs").open("a") as handle:
        handle.write('\n'+replace(exercise, boundary, entries+boundary))


if __name__ == "__main__":
    if sys.argv[1] == "--project":
        apply(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        configure(Path(sys.argv[1]))
