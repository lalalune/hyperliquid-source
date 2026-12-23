# RE-012 / Issue #3911 · Profiled lock writer delay report

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 221b722368. This packet follows the unregistered writer in the
[transport inventory](../RE-012-node115-transport-mapped-inventory/inventory.tsv).
All observations use static ELF reads.

## From drain to report

At 0x4771af3 the drain at 0x47718a0 calls 0x47744e0. The latter allocates
128 bytes and emits a timestamp via 0x4779470. At 0x477456a the map
discriminant selects either a tree traversal or two spans of 48-byte
elements. The frame passes the iterator to 0x4776230 at 0x4774634.
That collector escapes string contents using 0x4778320 and calls
0x4771750 for the payload. The latter references n, total and max at
0x7e1447, 0x7e1448 and 0x7e144d. Its first field uses 0x4777ad0 and
the last two use 0x47781a0. The completed line goes to 0x14c37f0.

The [Rust implementation](../../../src/net-utils/src/rw_lock/report.rs)
uses the existing sorted drain and its collision policy. It supplies
borrowed string keys and the count, total and maximum delay in seconds.
The time and owned stream are supplied by the caller. Wiring the cadence
and stream lifecycle to the lock remains open. Types and names are
inferred. The new API is available with the existing tcp-reports feature.

## Comparison

The factory for this comparison uses the [JSON line roots](../RE-012-node115-json-framing/)
and extracts WriterDelay and both Serialize implementations from net-utils.
The registered writer has an exact 791-byte FDE and STT_FUNC. Of these
743 bytes agree raw and all 735 positions outside the fourteen four-byte
compiler relocations agree. All 40 bytes of the exception table agree.
The [verifier](verify_delay.py) follows the first typed wrapper, checks
every call and GOT destination, and follows collect_map through the
entry serializer down to the three literal references. The field-name
control substitutes Total in the compile-only copy. The frame bytes
remain identical but the schema check fails. No operands are placed.

Only 0x47744e0 receives credit. The two reserve paths use a single
compiled reserve function. The verifier follows each original path
through its own finish_grow and checks both levels against the complete
compiled bodies and all four jemalloc slots. Neither helper receives
credit. The other helpers are identified by their call roles, including
the timestamp and typed map passed to the serializer. The timestamp
(320 versus 336 bytes), map collector (1,037 versus 2,988), payload
serializer (269 versus 326) and error destructor (173 versus 209)
remain different in this build. No helper identity, complete drain,
or component milestone is claimed.

## Source pin and serialize form (2026-12-23)

Observation: from 043376195c on, src/net-utils/src/rw_lock/report.rs
serializes DelayReport with collect_seq. build.py compiled that file
directly, so the packet stopped reproducing (0x47744e0 rebuilt at 781
bytes). The packet also pinned serde_json 1.0.154, which no longer
resolves against net-utils' =1.0.152. It now pins serde_json =1.0.152
from src/global-constants/vendor and compiles its own copy,
[delay_report.rs](delay_report.rs), which is report.rs as it was before
043376195c (the collect_map form). With that copy the rebuild is equal to
the recorded body: 791 bytes, 735 of 735 bytes equal outside relocation
fields. records.json and rebuilt.hex are unchanged.

Observation ([callee_brackets.py](callee_brackets.py)): #115 0x4776230,
the map collector that 0x47744e0 calls, stores [ , ] around each entry
and between entries, and 0x4771750 stores { }. #115 therefore writes an
array of [key, stats] pairs, as 043376195c says, and the binding symbol
collect_map recorded for 0x4776230 names the wrong serde method.

Negative ([variants.py](variants.py)): collect_seq over the mapped
iterator gives 781 bytes and collect_seq over the raw iterator gives 795.
Neither matches.

Inference: the caller 0x47744e0 is reproduced only by the collect_map
call shape. The source form that gives both this caller and the 2,988-byte
pair-array collector is unknown. src/ keeps collect_seq for behavior. This
packet credits only 0x47744e0, equal outside relocation fields, as before.

## Evidence

- Change types: non-ui.
- Proof of change: [Comparison, call bindings and lengths](records.json), [unplaced compiler bytes](rebuilt.hex) and [corruption tests](../../../tests/test_transport_a_delay_115.py).
- Test results: [Offline log](offline.log) includes the static comparisons and selected Cargo output.
- Runtime logs: [Offline results](offline.log) only. Neither captured executable nor the compile-only driver was run.

The older report manifest could not resolve rand offline. The locked
packet uses the repository vendors and retains serde_json raw_value.
The comparison uses rustc 1.95.0, edition 2021, opt-level 3, ThinLTO,
three codegen units, overflow checks and tikv-jemallocator 0.6.0.
Reproduce from the checkout root in a fresh directory.

```sh
d=research/work-items/RE-012-i3911-a-delay
w=$(mktemp -d work/delay.XXXXXX)
python3 -B "$d/build.py" "$w"
python3 -B "$d/verify_delay.py" "$w"
python3 -B -m unittest discover -s tests -p test_transport_a_delay_115.py -v
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features tcp-reports,profiled-lock,tokio-permits
python3 tools/byte_window_overlaps.py
(cd "$d" && sha256sum --quiet -c MANIFEST.sha256)
```
