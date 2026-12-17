# RE-012 | Which key is serialized by both TCP reporters?

The poll offsets in this packet refer to the [earlier writer](../RE-012-node115-report-timestamps/logs-before.txt).
For the current writer and a replay of these inputs in an isolated copy,
see the [timestamp comparison](../RE-012-node115-report-timestamps/README.md#reproduction).

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
base `043140db1f03cf49f10d462436a5f385ad28abb3`. This continues the
[registry comparison](../RE-012-node115-registry-keys/README.md)
and [reporter traces](../RE-012-node115-tcp-reports/README.md). The
scope is endpoint, traffic array and count formatting after the snapshot
lock is released. All captured code was read statically.

## Observations

The traffic framer at `0x477433b` calls `0x47775c0`. It handles empty
arrays and uses distinct paths for the first and later elements. Both
paths pass the row address to `0x4781f10`, at `0x477761f` and
`0x47777cc`. The LZ4 framer at `0x477410b` calls `0x4776de0`,
which makes the same two endpoint calls at `0x4776e3f` and `0x47770c4`.

| Load | Offset | JSON value |
| --- | --- | --- |
| 0x4781f43 | +6 | `Out` for tag one and `In` for tag zero |
| 0x4781fd6 | +0 | Dotted IPv4, through 0x4772bc0 |
| 0x4781fe4 | +4 | Unsigned decimal port |

The port formatter tests 9,999, 99 and 10. It uses the 200 bytes of
decimal pairs at `0x7e1b20` and copies at most five digits. The rate
at +8 in a traffic row reaches the float writer through `0x64e13d0`
unless nonfinite, which yields JSON null. The LZ4 count calls at
`0x4776e7d`, `0x4776ee2`, `0x47770f7` and `0x4777166` go to
`0x4779320`. That formatter uses a separate pair table at `0x7e17d6`
and the itoa location at `0x6496c90`, line 224 column 1.
The aggregate has its own tuple field writer at `0x4776000`.

## Reconstruction and boundaries

[The writer](../../../src/net-utils/src/tcp/asynchronous/logs.rs) now
implements Serialize on the same private RegistryKey used by the hash
maps. The consumed snapshots become typed row vectors for the two tasks.
The public snapshot tuples and the emitted JSON are unchanged. The new
type replaces the [earlier](logs-before.txt) intermediate tuple containing
a string slice. The previous generic tuple element was 881 bytes. It
was classified as a dependency mismatch. The matching body is the
net-utils implementation of Serialize for RegistryKey, which selects
the direction strings and field order. The sequence writer and decimal
formatter are upstream dependencies. No original name or derive macro
is established by the matches.

| Function | Address | Target | Rebuilt | Raw equal | Equal unmasked |
| --- | --- | ---: | ---: | ---: | ---: |
| RegistryKey::serialize | 0x4781f10 | 811 | 811 | 763 | 747/747 |
| Traffic collect_seq | 0x47775c0 | 1295 | 1295 | 1233 | 1215/1215 |
| itoa u64 | 0x4779320 | 322 | 322 | 294 | 294/294 |
| LZ4 collect_seq | 0x4776de0 | 2006 | 1406 | — | — |
| Aggregate integer field | 0x4776000 | 553 | 528 | — | — |
| Timestamp | 0x4779470 | 336 | 306 | — | — |

[The proof](proof.py) recovers the task vtables, three writer edges and
first and later elements in both vectors. Four unchanged child bodies
are compared again without additional credit. The [records](records.json)
include native bytes, full STT_FUNC extents, offsets into the decoded
[object data](rebuilt.hex) and raw differences. Only four-byte PC32,
PLT32 and GOTPCREL displacements are masked. Each operand has a separate
destination check. Changing each of the 2,256 unmasked bytes and redirecting
each of the 43 fields fails its respective check. The external panic
bodies and libc memcpy implementation are outside the comparison.

[This profile](Cargo.lock) uses itoa 1.0.11 with serde_json 1.0.154.
Only the comparison lock changes that package. With the ordinary crate's
itoa 1.0.19, the endpoint is 848 bytes and the LZ4 sequence is 2049.
The traffic array remains 1295 bytes. The [older-profile replay](writers.json)
pins the changed edges and 848-byte endpoint, retaining all six previously
qualified serializer bodies and both task polls. The direct count helper
uses the separate [RE-008 compiler root](../RE-008-node115-consensus-referenced-helpers/integer.rs)
and the same authenticated archive. The reporting build inlines count
formatting into a tuple element. Its count transfer does not match the
four direct node calls. No call graph or version equivalence is claimed.

## Replay blockers

The previous writer replay failed at object offset 550. The new vectors
call collect_seq at 541 and reach RegistryKey directly. The two
[writer](../RE-012-node115-tcp-reports/replay.py)
[checks](../RE-012-node115-report-timers/writers.py) retain the original
paths and now check the direct vector build separately. After the row
change the [24-unit build](timers-before.toml) produced a 268-byte
driftsort_main and 263-byte writer drop instead of 276 and 450.
Using 48 net-utils codegen units restored all archived timer and traffic
comparisons, including the older negative bodies. The reporting driver,
Tokio 1.53.1, ThinLTO and overflow checks are unchanged.

## Reproduction

Linux x86-64 with Rust 1.95.0, LLVM 22.1.2, Python 3.14.10, GNU objdump
2.47 using Intel syntax over exact FDE ranges, cached crates and the
authenticated ELF. The integer helper uses one codegen unit, opt-level
3, PIE, checked overflow and a source-prefix remap to the path read from
the target Location. The archive is checked before extracting the two
Rust source files into a temporary build directory.

```bash
set -eu
prefix=research/work-items/RE-012-node115
p=$prefix-report-endpoints
for run in a b; do
  (
    export RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR="work/tcp-endpoint-$run"
    for root in report-timers report-endpoints; do
      cargo +1.95.0 build --offline --locked --release --manifest-path "$prefix-$root/Cargo.toml"
      python3 -B "$prefix-report-timers/proof.py" "$CARGO_TARGET_DIR"
      python3 -B "$prefix-traffic-sort/proof.py" "$CARGO_TARGET_DIR"
    done
    python3 -B "$p/proof.py" "$CARGO_TARGET_DIR"
    export CARGO_TARGET_DIR="work/tcp-writers-$run"
    for root in tcp-stream-polls tcp-reports; do
      cargo +1.95.0 build --bins --offline --locked --release --manifest-path "$prefix-$root/Cargo.toml"
    done
    python3 -B "$prefix-tcp-stream-polls/verify.py" "$CARGO_TARGET_DIR"
    python3 -B "$prefix-tcp-reports/replay.py" "$CARGO_TARGET_DIR"
  )
done
for opts in '--features tcp-reports' '--all-features' '--release --all-features'; do
  cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml $opts
done
for name in first_party_byte_census_115 node115_catalogue '*transport*115'; do
  python3 -B -m unittest discover -s tests -p "test_$name.py"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: [Offline checks](validation.txt) include 102 reporting tests and 140 all-feature tests in each of debug and release. The [earlier repository test](../RE-012-node115-admission-diagnostics/validation.txt) had failures in 79 of 1,793 files and preceded this work.
- Proof of change: Two builds reproduced the endpoint, traffic array and separate count formatter. All 65,536 ports in both directions were checked for field order, decimal spelling and IPv4 octets. Three named candidates differ in extent. Transport identity remains open.
- Runtime logs: [Validation](validation.txt) records synthetic JSON, local loopback and temporary file checks. No captured process, signing keys, public network, chain actions, container or hosted CI run.
