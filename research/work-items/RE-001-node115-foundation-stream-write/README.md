# RE-001 | Buffered record append

Node #115 Linux x86-64 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus local work.
Static target and offline Rust tests.

## Result

The [implementation](../../../src/node115-base/src/record_writer.rs)
reproduces `0x14c37f0..0x14c389b` with 149 raw bytes equal and all 139
outside eight four-byte relocations equal. The [verifier](verify.py)
scans for direct E8 calls, decodes from each unwind start and checks
96 sites in 96 distinct FDEs, including `0x15464c5`. These are caller
observations, with no byte credit for callers.

At `0x14c381c` a length below remaining space reaches memcpy, otherwise
`0x14c3882` calls `0x1533d60`. The comparison at `0x1533d84` skips
the preliminary flush when the record fits exactly. The next comparison
at `0x1533d9d` selects direct file I/O for a record at least as large
as the entire buffer. Thus the last byte of a partially filled buffer
can stay pending. A 16 KiB record on an empty buffer bypasses it.
Both cold write outcomes converge at `0x14c3838`, dropping an error
first if present. The gate at +56 is checked even after a write error.
A true decision obtains the writer again, flushes and drops any error.

The [new test](../../../src/node115-base/tests/record_capacity.rs)
holds time fixed, primes the gate with an empty record, fills 16 KiB
in two writes, observes the file on an empty write and the first excess
byte, flushes explicitly and checks direct publication at full capacity.
This checks file visibility. It makes no storage durability claim.

## Build context and limits

The [prior comparison](../RE-001-node115-foundation-record-writer)
keeps its 169-byte negative. Here a [dependency](support.rs) contains
the production gate and instantiates the standard buffered write.
The [driver](main.rs) includes the production record writer unchanged.
ThinLTO emits indirect calls to the gate and cold path, direct calls to
the writer, buffer flush and error cleanup, and a memcpy import. This
is one reproducible compiler arrangement. The original module split
is unknown.

[Records](records.json) retain all symbol bindings, raw differences
and four local extent mismatches. The lazy writer, gate, I/O error
drop and cold write are respectively 498/354, 345/416, 173/209 and
693/277 bytes. The 346-byte buffer flush agrees again. Other cold
write trials gave 120, 258 and 263 bytes. The present comparison
credits only the 171-byte append FDE. The [writer](../RE-001-node115-foundation-liner)
and [release](../RE-001-node115-foundation-stream-release) packets
preserve separate support comparisons.

## Replay

Use the offline [map helper](../RE-001-node115-foundation-map-helpers)
dependencies and run from the repository root.

```bash
p=research/work-items/RE-001-node115-foundation-stream-write
w=work/foundation-wave20-integrated
for i in c d; do
    bash "$p/build.sh" "$w/wr-$i" "$w/helpers-$i/release/deps"
    python3 -B "$p/verify.py" "$w/wr-$i"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --locked --offline
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --locked --offline --features tokio-supervision
```

[Offline results](validation.txt) include the two builds and controls
on the [object bytes](rebuilt.hex). No captured binary was run.
