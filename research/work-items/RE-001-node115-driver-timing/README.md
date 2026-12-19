# RE-001 #3929 | Who constructs the fast and slow block timers?

Node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `46381636e50ceee19f5fe5f5b00cd6793df2e06d`. ELF virtual
addresses, exclusive ends. Static analysis and offline compilation only.

## Evidence

The [sampler behavior](../RE-012-node115-abci-latency-observers/) and
[task launch](../RE-017-abci-compact-root-115/) identify two profiles.
[drivers.py](drivers.py) checks them against the FDE-wide reference
scan. Only these two callers refer to 0x51c9cb0..0x51c9fc5. Both use
the sole RELATIVE pointer at 0x64ebbc8, both use the same sampler
Location at 0x64a3648 and both reference node/src/node.rs.

| Driver | Site | Prefix | Seconds | Output |
| --- | --- | --- | ---: | --- |
| 0x5a34440..0x5a3539f | 0x5a3468a | node_slow | 0.5 | rsp+0x2b8 |
| 0x5a6e1e0..0x5a70656 | 0x5a6e22a | node_fast | 0.35 | rsp+0x578 |

The [snapshot 3](../RE-001-node115-fde-residual-ledger-s3/) bracket for
0x5a34440 is rust-std. The seven-component graph also reaches it from
info-api. Stronger owner evidence is available. At 0x5a6ce51 the launch
passes the string `node slow abci_state driver` with table 0x64b8a00 to
the scheduler through 0x64e1750. The table has drop 0x5a579d0, size
184, alignment 8 and callback 0x5a34440. This callback includes
transport and Tokio code. It creates the slow sampler itself and uses
the same node-owned sampler source site as the fast driver. I propose
counting the entire slow callback once under node-runtime. The fast
driver already belongs to the review. Neither driver is compared here.
The shared sampler constructor is a single new node-runtime member.
[Driver records](drivers.json) include the launch and call bytes,
per-site incoming and outgoing edges, slots and source Locations.
Each profile rejects swapping just the name, threshold or stack offset.

## Implementation and comparison

[timing.rs](timing.rs) builds the three observers in one expression
so the four formatted names remain live until the writer is installed.
The third observer consumes a by-value secondary setting. A scratch
block that ended this string's lifetime early gave 799 bytes with one
unit and a simplified writer. The retained one-unit control with the
real DailyLiner gives 807 bytes. Two units give 789. The observer
layout is a witness for destruction and movement. The daily and
observer constructors are external Rust ABI declarations, unresolved
in the probe. The shared object is never loaded.

[Raw comparison](census.json) and [output](probe.log) give start, length,
raw object and linked matches, fixed bytes, field count, same-fixed
candidates, same-destination candidates, LSDA bytes and FDE fixed equality.

| Start | Role | Bytes | Raw object | Raw linked | Fixed |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x51c9cb0 | constructor | 789 | 666 | 685 | 665 |
| 0x51c4410 | observer drop | 188 | 156 | 156 | 156 |
| 0x5616320 | string Display | 19 | 16 | 16 | 15 |

Only the constructor is newly registered. Its STT_FUNC covers the
section. All 31 four-byte PC32, PLT32 and GOTPCREL fields have addend
-4 and zero object contents. Replay checks node and linked destinations,
including the four full format templates, exact doubles, memcpy imports,
unwind PLT, six relative slots and direct placements. The loaded memcpy
pointer accounts for four register calls. The same rules cover nine
fields in the two existing dependency controls. Omitting each field,
flipping each byte's low bit, truncation and extension all fail. The
cleanup resolves uniquely among 14 fixed matches. All 44 Display
candidates share destinations, so the address taken by the constructor
selects this instance. Both LSDA tables match (112 bytes). The constructor
object FDE has four extra trailing zero bytes and a changed length.
CIE and personality identity remain open.

The linked observer drop calls a 419-byte DailyLiner destructor where
the target uses 360 bytes at 0x51c3960. A [separate match](../RE-001-node115-foundation-daily-cleanup/)
does not resolve this build's difference. The 33-caller observer
constructor 0x1548bb0 and 22-caller writer constructor 0x1546700 are
shared boundaries. Their full code, transitive calls and data remain
open here. No global linkage or execution equivalence claim.

## Proposed inventory and limits

[Review](review.tsv) isolates these two additions to the
[map review](../RE-001-node115-client-map-removal/) frozen at
669267a1a02baa116c3a37032a81c2fa3d4839db. The 791 prior node-runtime
candidates become 793 disjoint intervals and 578,934 bytes. Of those,
169 are raw and 583 relocation-qualified. The other 41 comprise
37 open, three unequal extents and one placement-only record.
[Scan output](drivers.log) gives start, end, incoming function count,
relative slot count, Locations, outgoing references, unresolved and
indirect sites, then code and reference family representatives.
Counts precede local import and register-call resolution. The review
does not incorporate unrelated later registry changes. The scan can
miss computed destinations. No complete total or gate is proposed.
Next compare the observer constructor and identify its other users.

## Reproduce

Use repository root, Bash, Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, rustc and Cargo 1.95.0, cached locked dependencies
and history for the reference graph. The reader harness pins the base
library and tikv-jemallocator. No network or target execution.

```bash
set -eu -o pipefail
p=research/work-items/RE-001-node115-driver-timing
w=work/driver-timing
mkdir -p "$w/index"
git archive 669267a1a02baa116c3a37032a81c2fa3d4839db research/byte-windows.json research/byte-windows | tar -x -C "$w/index"
python3 -B research/work-items/RE-001-node115-eight-way-closure/scan.py
python3 -B research/work-items/RE-001-node115-client-map-removal/refresh.py "$w/index" research/work-items/RE-001-node115-consensus-read-drop/review.tsv "$w/prior"
for x in a b; do
    bash "$p/build.sh" "$w/$x" "$w/deps-$x"
    python3 -B "$p/census.py" "$w/$x" > "$w/$x/probe.log"
    diff -u "$p/probe.log" "$w/$x/probe.log"
done
python3 -B "$p/drivers.py" "$w/prior/review.tsv" "$w/check.tsv" > "$w/check.log"
diff -u "$p/drivers.log" "$w/check.log"
cmp "$p/review.tsv" "$w/check.tsv"
CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 python3 -B -m pytest -q tests/test_{slow_abci_driver_recv,node_runtime_abci_latency_record,byte_window_overlaps,byte_windows_io}*.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Append `--write` to regenerate each Python output and `--register` to
census.py to replay registration through register_census_delta into
fp-node-runtime.json. Regenerate the catalogue after registration.
