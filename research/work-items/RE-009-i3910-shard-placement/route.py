"""Rebuild the existing router probe with separate owners for its two lazies.

The recovered db/src/db_hub.rs:51:18 Location fixes the spelling, line and
column to reproduce in this probe. There is no claim of original source text.
"""
import shutil
import sys
from pathlib import Path

src = Path('research/work-items')
out = Path(sys.argv[1]).resolve()
items = out / 'research/work-items'
items.mkdir(parents=True)
(out / 'src').symlink_to(Path('src').resolve(), target_is_directory=True)
owner = 'RE-009-node115-owned-dir-lifetime'
(items / owner).symlink_to((src / owner).resolve(), target_is_directory=True)
router = 'RE-009-node115-storage-shard-router-byte-matches'
writer = 'RE-009-node115-db-router-construction'
for name in (writer, router):
    (items / name).mkdir()
    for filename in ('Cargo.toml', 'Cargo.lock'):
        shutil.copyfile(src / name / filename, items / name / filename)

# Same crates, same two accessors. Independent units give each Once call its
# own copy of std's identical Location, instead of coalescing both pre-link.
access = (src / router / 'access.rs').read_text()
decl, functions = access.split('/// Configuration bytes')
condition, prefix = functions.split('pub fn prefix')
constants = 'use global_constants::{AwsName::*, STATIC_CONFIG};'
(items / router / 'access.rs').write_text(decl.replace(constants, '') + 'pub fn prefix' + prefix)
projection = (src / writer / 'writer.rs').read_text()
projection += '\npub mod profile {\n' + constants + '\n/// Configuration bytes' + condition + '}\n'
(items / writer / 'writer.rs').write_text(projection)
manifest = items / router / 'Cargo.toml'
manifest.write_text(manifest.read_text().replace('"router.rs"', '"db/src/db_hub.rs"'))
text = (src / router / 'router.rs').read_text()
text = text.replace('shard_router::writers_disabled', 'db_router::profile::writers_disabled')
text = text.replace('    let shard =', '    let h = &hub.handles;\n    let shard =')
text = text.replace('db: hub.handles[', 'db: h[')
lines = text.splitlines()
i, = (i for i, line in enumerate(lines) if 'db: h[' in line)
if i >= 51 or lines[i].index('[') != 17:
    raise ValueError('probe source drift')
path = items / router / 'db/src/db_hub.rs'
path.parent.mkdir(parents=True)
path.write_text('\n' * (50 - i) + text)
