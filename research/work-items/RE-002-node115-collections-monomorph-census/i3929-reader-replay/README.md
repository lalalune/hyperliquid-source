# RE-002 #3929 · Collections reader overlaps

Foundation dependencies, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Before run on efdf5df6ddf3b04aa400dc15bb303294bee1ace8.
Final verification on 4b1299902ba8dfe68f89c7f159f158126de70016.

## Blocker and result

The original census stops at `node115-coll-w12-23a5040` (before.log).
The placement scan expects an ID or comparison metadata. Both readers
index unlinked compiler bodies through `models` and store the ELF hash
in `sha256`. Verification now checks those two pinned records files
against the original census and exact live owner. Generation is unchanged.
A stale MessagePack file pin still blocks replay (stale-pin.log, trace
excerpt during refresh to c12e2ccc9245e0cda98f7b69a3dacf2b29322ac4).
Commit b378c1f232db618d50a289db987dc69acd992324 changed the support
model index from 1068 to 1052. Its bytes and fields still agree.

The single registry owner at ELF VA [0x23a5040, 0x23a51b7) is the
rust-alloc BTreeMap FromIterator placement in the iterator-link packet.
The FDE spans 375 bytes at file offset 0x23a4040. JSON model 39 and the
original census section both hash to
`04dc9e4838a729c75f0c4da6efcd6ad5239e54a01977049114ea29b4fe700027`.
340 bytes agree raw and all 339 outside the nine four-byte displacements
agree. The call at 0x23a5159 resolves to 0x26c6b90. The linked slice at
offset 5736 matches all 375 bytes without masks (target.log).

Across 18 JSON rows and one MessagePack support row, 6,303/6,934 bytes
agree raw, all 6,266 outside the recorded relocation fields agree, and
all 6,934 linked bytes agree (linked.log). These repeat existing windows.
At 0x5ca92d0 the registry names Vec Write::write_all and the support
model names String Write::write_str. Byte identity leaves the original
type unresolved. Caller analysis would be needed to distinguish aliases.
No new ownership, helper closure, compiler provenance or gate claimed.

## Reproduce

Run from the repository root with Python 3.12.3 and GNU binutils 2.42.
The focused suite produced before.log and after.log at the revisions above.
Reader replays use stored sections (readers.log). Paths in error
logs are relative to the checkout.

```bash
p=research/work-items/RE-002-node115-collections-monomorph-census
q=research/work-items/RE-002-node115-hashbrown-collections-iterator-link
python3 -m unittest discover -s tests -p test_collections_monomorph_census_115.py -v
python3 research/work-items/RE-002-node115-elf-json-small-map/replay.py
python3 research/work-items/RE-002-node115-elf-rmp-struct-readers/replay.py
make index fde-index
sha256sum artifacts/node/115/hl-node
readelf -WS artifacts/node/115/hl-node | grep ' .text '
grep -E '^0x(23a5040|5ca92d0)\b' work/index/node-115-fde.tsv
objdump -d --start-address=0x23a5040 --stop-address=0x23a51b7 artifacts/node/115/hl-node | grep -E 'call|ret|23a5040:'
dd if=artifacts/node/115/hl-node bs=1 skip=$((0x23a4040)) count=375 status=none | sha256sum
dd if="$q/linked-code.bin" bs=1 skip=5736 count=375 status=none | sha256sum
PYTHONPATH="$p" python3 - <<'PY'
import census as c, json
from pathlib import Path
elf = Path(c.TARGET).read_bytes()
assert c.sha(elf) == c.TARGET_SHA256
text = next(s for s in c.sections(elf) if s['name'] == '.text')
live = {w['id']: w for w in c.load_registry(c.ROOT)['windows']}
orig = {(w['start'], w['end']): w for w in json.loads((c.HERE/'census.json').read_bytes())['windows']}
for packet in c.READER_RECORDS:
    d = json.loads((c.HERE.parent/packet/'records.json').read_bytes())
    print(packet, 'VA end model raw outside linked')
    for row in d['records']:
        s, e = row['start'], row['end']
        if (s, e) not in orig:
            continue
        w = orig[s, e]
        owner = live[w['id']]
        assert c.repeats_reader_model(row, d['models'][row['model']], owner, w)
        src = owner['source']
        j = text['offset'] + s - text['address']
        data = Path(src['path']).read_bytes()
        assert data[src['offset']:src['offset']+src['length']] == elf[j:j+e-s]
        print(hex(s), hex(e), row['model'], row['raw_equal'], row['outside'], e-s)
PY
```

Cargo 1.97.1 (c980f4866), rustc 1.97.1 (8bab26f4f). Both offline build
attempts exited 101 (build.log). The cache lacks tikv-jemallocator and
the repository vendor fallback lacks shlex checksum metadata. A fresh
1.95.0 build remains unverified here.

```bash
d=work/i3929
RUSTFLAGS='-C save-temps' CARGO_TARGET_DIR="$PWD/$d/build" cargo +stable build --locked --offline --manifest-path "$p/harness/Cargo.toml" --release --target x86_64-unknown-linux-gnu
mkdir -p "$d/vendor"
ln -s "$PWD"/src/node115-consensus/vendor/{cc-1.12.0,find-msvc-tools-0.1.16,shlex-2.0.1} "$PWD"/src/net-utils/vendor/libc-0.2.191 "$PWD"/src/node115-risk-spot-keyed-refresh/vendor/tikv-jemalloc* "$d/vendor/"
RUSTFLAGS='-C save-temps' CARGO_TARGET_DIR="$PWD/$d/build" cargo +stable build --locked --offline --manifest-path "$p/harness/Cargo.toml" --release --target x86_64-unknown-linux-gnu --config 'source.crates-io.replace-with="local"' --config 'source.local.directory="work/i3929/vendor"' -j4
```
