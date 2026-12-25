"""Project the repository's Rust shard guard into the #115 panic coordinate."""
from pathlib import Path
import sys

root = Path(sys.argv[1])
line = int(sys.argv[2]) if len(sys.argv) > 2 else 85
text = (root / 'roots.rs').read_text()
start = text.index('fn check_db_home_core')
panic = text.index('panic!', start)
old = text.count('\n', 0, panic) + 1
if old != 35 or line < old or text[panic-12:panic] != ' ' * 12:
    raise ValueError('guard position changed')
target = root / 'db/src/db_home.rs'
target.parent.mkdir(parents=True, exist_ok=True)
target.write_text('\n' * (line - old) + text)
toml = root / 'Cargo.toml'
content = toml.read_text().replace('path = "roots.rs"', 'path = "db/src/db_home.rs"')
before = 'global-constants = { path = "../../../src/global-constants" }'
if content.count(before) != 1:
    raise ValueError('guard dependency changed')
toml.write_text(content.replace(before, before[:-2] + ', features = ["node-json"] }'))
# Use the node-json reconstruction's existing pinned path dependencies.
manifest = (root / '../../../src/global-constants/Cargo.toml').read_text()
patch = manifest.split('[patch.crates-io]\n')[1]
patch = patch.replace('path = "', 'path = "../../../src/global-constants/')
with toml.open('a') as out:
    out.write('\n[patch.crates-io]\n' + patch)
