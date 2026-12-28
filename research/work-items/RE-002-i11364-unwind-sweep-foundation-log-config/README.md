# RE-001 #3906 and RE-002 #11364 | Log configuration

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial comparison on 289d42beebe64ece83bb22b4fec5e071d30f859b.
Repeat build on e25807286bc26e6847d7f6c81083dbe183493424 plus these changes.
Only the offline probe ran. All observations of #115 come from static reads.

## Which stream gets a file?

The [Rust implementation](../../../src/node115-base/src/log_config.rs) takes
the resolved live flag, directory, day and settings. It returns the logger
and appender choices. The path helper is now visible inside the crate.
The caller at `0x15a3b90` processes stdout as Warn before processing Error.
Each stream makes the following choice independently, in order.

| Condition | Result |
| --- | --- |
| Filename present in live mode | Assert `!is_live` |
| Filename present otherwise | Clone the filename verbatim, including an empty string |
| Custom directory present | `<dir>/<warn or error>/<YYYYMMDD>` |
| Live with stdout logging disabled | `<cham_dir>/data/log/<group>/<warn or error>/<YYYYMMDD>` |
| All other inputs | Console |

The [instruction list](sites.txt) records addresses, operands and resolved
RIP destinations. On the initialized path the first byte at `0x64f01b0`
must be nonzero and the next byte must have its low bit set for live mode.
At `0x15a3c55..0x15a3c5e` two stack bytes save this flag and the result of
ORing its inverse with settings byte `+0x4d`. The sentinel is the high bit
alone in a 64-bit capacity word. The stdout and error tests at `0x15a3f15`
and `0x15a4216` read the capacities from settings offsets 24 and 0.
The present arms branch to the same panic site with source location
`base/src/log/handle.rs:109:25`. Their copy paths jump past the helper.
The absent arms call it with a missing or daily fallback and the custom
directory at offset 48. This explains why an explicit filename takes
precedence even though [the helper](../RE-001-node115-foundation-log-stream-path/)
alone prefers a directory.

## Which loggers receive the streams?

The loop compares the index with 5 and passes the resulting byte to
`0x153d770` twice. The formatter selects the five bytes `trade` for that
index and `infra` elsewhere. The name formatter at `0x153d710` uses the
pointer and length tables at `0x63fd9b0` and `0x466c30`. The logger uses
`0x6400220` and `0x468e60`. Both pairs yield the same 13 labels.
The increment at `0x15a3c4a` maps the settings discriminant to levels 1–4.

The builder loads the same 48-byte encoder pattern on the console and
file paths. The rolling file path appends the literal `_overflow{}`,
passes zero and the configured count at offset 72 to the roller builder,
and stores 209,715,200 as the size limit. The two map lookups compare
against keys 0 and 1 before the removal calls at `0x15a4d6f` and
`0x15a4e5f`. Their payloads return through stack slots `+0x210` and
`+0x220`. Only the error appender gets a threshold of 1. Its vtable
entry at `0x63ffb98` resolves to the compare and carry sequence at
`0x15b49e0`. The warn appender has an empty filter list. An error
record can thus pass both appenders. The logger is additive. The root
has level zero and no appenders.

## Comparison and limits

The replay checks 208 instructions, two tables, format literals, the
assertion and indirections. It checks the [compressed Rust output](trace.txt.xz)
against a separate transcription of the branches. The matrix covers four
levels, both live and stdout flags, and absent, empty and named directory
and filename options. Live assertion cases are handled by the
[Rust tests](../../../src/node115-base/tests/log_config.rs). The 240
successful settings produce 3,120 logger rows. Eight configurations also
construct real log4rs 1.3.0 objects in a fresh scratch directory and test
filter responses without installing a global logger.

The stream helper at `0x15ae430` matches the earlier compiler body hash.
All 15 fields are placed against the [prior reference observations](../RE-001-node115-agy-foundation-relocation-fields/).
The resulting 382 bytes match with no masks and all six unwind fields
agree. This adds one unwind verdict for an already registered body.

The probe's `configure` function is 2,386 bytes against the target's
10,617. It delegates decisions and appender assembly to separate helpers.
The [raw records](records.json) keep this negative separate from the
[unwind ledger](results.tsv). The probe lockfile describes the experiment.
It does not establish the node's dependency graph. Global initialization,
allocation and I/O failure handling, cleanup, actual rollover behavior,
builder identity and full Foundation review remain open.

## Evidence

- Change types: non-ui
- Test results: [Offline checks](offline.log) include both base configurations and five packet tests. Repository verification stopped at the existing EVM RPC digest mismatch.
- Proof of change: [Corruption tests](../../../tests/test_foundation_log_config_115.py) alter mode and assertion branches, the trade index, threshold, name pointers, filter dispatch, helper bytes, relocation addends, unwind and output rows.
- Runtime logs: [Offline output](offline.log) and [comparison results](branches.json).

Run from the repository root with cached dependencies.

```sh
packet=research/work-items/RE-002-i11364-unwind-sweep-foundation-log-config
out=$(mktemp -d)
make doctor
make verify
make reproduce
cargo +1.95.0 test --locked --offline --manifest-path src/node115-base/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/node115-base/Cargo.toml --features tokio-supervision
bash "$packet/build.sh" "$out/repeat"
python3 -B "$packet/replay.py" --objects "$out/repeat"
python3 -B "$packet/replay.py"
python3 -B -m unittest -v tests/test_foundation_log_config_115.py
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```
