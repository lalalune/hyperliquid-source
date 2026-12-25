"""Apply a source-only variation to the writer-reference stream projection."""
from pathlib import Path
import sys

path = Path(sys.argv[1])
source = path.read_text()
mode = sys.argv[2]
start = source.index('    Route {\n        pending: if')
end = source.index('\n}\n', start)
build = source[start:end]
pending, suffix = build.split('pending: ', 1)[1].split(',\n        table: ', 1)
table, writer = suffix.split(',\n        writer: ', 1)
writer = writer.removesuffix(',\n    }')
members = '    table: Table,\n    writer: Journal,\n    pending: Option<Tree<N>>,'
assert source.count(members) == 1
assert source.startswith('\n') and '#![forbid(unsafe_code)]' in source
if mode == 'locals':
    pending = pending.replace('\n    ', '\n')
    replacement = f'''    let pending = {pending};
    let table =
        {table};
    Route {{
        table,
        writer: {writer},
        pending,
    }}'''
    source = source[:start] + replacement + source[end:]
elif mode == 'pending':
    source = source.replace(members, '    pending: Option<Tree<N>>,\n    table: Table,\n    writer: Journal,')
elif mode != 'stream':
    raise ValueError(mode)
assert source.splitlines()[50].index('[') == 17 and 'db: h[' in source.splitlines()[50]
path.write_text(source)
