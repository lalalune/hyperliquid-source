# RE-012 #3927 — What changes on a newer gossip override?

Linux x86-64 node #115, node-runtime, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested from `63fe506bfdc61f7aec11bb1a722fcab2803c52e7`. Refresh through
`8a215b1ce68d48fab5699f76ff098633ff95f672` left the component and cited packets unchanged.

## Evidence

Change types: non-ui

Proof of change: The live poller already followed the [cadence and snapshot trace](../../RE-012-node115-gossip-override-cadence/).
The explicit file path performed startup validation twice, once in the decoder
conversion and once in the shared commit helper. It also lost the saved load
error. The explicit reload APIs in `src/node-runtime/src/gossip_config.rs` now
commit decoded snapshots, including empty roots. Only the watched path records
its decoder failure. Initial construction and polling cadence are unchanged.

Observed linked ELF VAs, before load bias, in [static.log](static.log):

* Admission callers 0x2acd967 and 0x2ad1880 use slot 0x64e7318 → 0x5a628d0.
  The tracked branch calls 0x57d2f80 at 0x5a62925 with the location
  `node/src/gossip_config.rs:103:32`. The indexed reload range ends at 0x57d329b.
* After the UTC check, 0x1502881 zeros the fractional mtime word.
  Signed date then unsigned seconds and fraction compare against +0x80/84/88.
  Equality takes 0x57d302c → 0x57d3108 without reading contents or touching +0x78.
* Newer metadata reaches 0x50dbcb0 at 0x57d304d. Tag 2 stores the error at
  +0x78 without advancing the accepted timestamp. On the other arm 0x57d311e
  releases the old collections, 0x57d3148..0x57d3178 replaces all 0x48 bytes,
  0x57d317f, 0x57d3189 and 0x57d3192 update the stamp and 0x57d31a6 clears the error.
  There is no intervening root-length or chain guard. The [decoder](../../RE-012-node115-gossip-config-decoder/)
  accepts an empty list. Thus a repair at a rejected timestamp can replace
  the snapshot, while changing bytes at the accepted timestamp cannot.

Test results: The three focused suites went from 9 passing and 4 failing
to 13 passing. Another 22 decoder, field, count and startup tests passed.
Runtime logs: [negative.log](negative.log) and [positive.log](positive.log)
retain test output from the first test executable onward with checkout prefix
removed. Only reconstructed Rust and offline analysis ran.

## Reproduce from repository root

Apply the three test diffs alone for the negative run (exit 101), then include
the implementation for the positive run (exit 0). Use the second command for
the additional tests on the patched tree.

```sh
mkdir -p work/w7
export CARGO_TARGET_DIR="$PWD/work/w7/build" TMPDIR="$PWD/work/w7"
cargo +stable test --no-fail-fast --locked --offline --manifest-path src/node-runtime/Cargo.toml --test gossip_live_reload --test gossip_file_reload --test target_behavior_115 -- --test-threads=1
cargo +stable test --locked --offline --manifest-path src/node-runtime/Cargo.toml --test gossip_config_decode --test gossip_config_field_types --test gossip_peer_count_option --test gossip_startup
```

The standalone decoder check (`python3 -B research/work-items/RE-012-node115-gossip-config-decoder/verify.py`)
reported `ValueError: retained file differs: native.tsv`. The comparison below
isolates the Capstone version field (4.0.2 here, 5.0.7 retained). All other
rows agree. The cadence check calls only its static inspection routine.

```bash
set -e
sha256sum artifacts/node/115/hl-node src/node-runtime/Cargo.lock
cargo +stable --version
rustc +stable --version
uname -sm
python3 -V
objdump --version |head -1
export PYTHONPATH=tools
python3 -B research/work-items/RE-012-node115-gossip-reload-callers/verify.py
python3 -B research/work-items/RE-012-node115-gossip-mtime-precision/verify.py
python3 -B - <<'PY'
import runpy
from pathlib import Path
d=Path('research/work-items/RE-012-node115-gossip-config-decoder')
v=runpy.run_path(str(d/'verify.py'))
a=(d/'native.tsv').read_text().splitlines()
b=v['native_report']().splitlines()
print('retained:',a[1], 'local:',b[1])
assert a[1].split('\t')[::2] == b[1].split('\t')[::2]
assert a[:1]+a[2:] == b[:1]+b[2:]
assert (d/'packages.tsv').read_text()==v['package_report'](None)
v=runpy.run_path('research/work-items/RE-012-node115-gossip-override-cadence/verify.py')
r=v['inspect'](v['load_image']())
print(r['location'], r['fdes']['0x57d2f80'])
print(len(r['instructions']), 'instructions,',len(r['edges']), 'edges,',len(r['relative']), 'slots,',r['controls'],'rejected mutations')
PY
objdump -d -Mintel -w --start-address=0x57d2f80 --stop-address=0x57d329b artifacts/node/115/hl-node |
  sed -nE '/57d(3009|300f|3018|301e|3026|302c|304d|3052|305a|3104|3108|3148|316c|3170|3174|3178|317f|3189|3192|31a6|31c3):/p' |
  sed -E 's/ <.*$//'
```

## Limits

This models the file transition after the time gate. The explicit Rust helpers
return errors to the caller and identify a watched path by path equality.
Aliases, concurrent changes, native error formatting and lock behavior remain
open. The trace establishes an admission-side read. It does not establish
an independent RPC method that reloads files. Next trace whether a specific
RPC handler reads that same tracker. No target execution, binary comparison,
normalization, two-build identity or gate claim. Pinned Rust 1.95.0 integration
is pending.
