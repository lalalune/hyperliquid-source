# RE-011 · #3917 · Deposit quorum policy writer

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `6085dd8fa5fde9b08d9656354fdce13d1ee2c067`. Static comparison.

## What changed

The [tracker probe](../RE-001-i3917-bridge-vote-tracker-serializers/)
originally needed library inline annotations. The
[plain writer probe](../RE-011-i3917-bridge-plain-writers/) established the
fallible output type and left `0x420ccf0` open. Can its caller bytes be built
with unmodified rmp 0.8.15 and rmp-serde 1.3.0?

Yes. The [state replay](../RE-011-i3917-bridge-state-rmp/) identifies
the two floating-point fields `q` and `i`. At `0x420cd5f` and `0x420cda7`
the writer loads the number **before** writing its key, then calls
`0x4199450` at `0x420cd97` and `0x420cde0`. The probe copies each value
into a small wrapper passed to `serialize_field`. Its local out-of-line
function calls the serializer's standard `serialize_f64`. This is one way
to express the observed ordering. It does not identify the original types.

## Comparison

Two builds reproduce the [prior unlinked body](../RE-001-i3917-bridge-vote-tracker-serializers/hsc_policy.o.bin)
byte for byte. The unlinked code matches #115 in 280 of 312 bytes.
All differences are the eight four-byte fields. The verifier uses the
earlier map for six direct calls and two key addresses, checks kind, offset,
addend, call role and literal content, then computes each displacement.
All 312 bytes match without masks after placement. The unwind records
compare equal. The [record](record.json) includes both bodies, relocations,
unwind and the outcome for each destination.

**Helper gap.** All six calls reach functions of different lengths in the
probe. In particular `emit_number` has 56 bytes against 486 for
`0x4199450`. The build does not reproduce inlining of `write_f64` inside
that helper. The array and map length writers have 735 versus 713 bytes,
and the string writer 1,307 versus 1,270. No helper credit, new window,
ownership change or progress update follows from this caller match.

## Reproduce

From the root with fresh output directories, run

```sh
p=research/work-items/RE-011-i3917-bridge-quorum-writer
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in q1 q2; do
    bash "$p/build.sh" "work/$d"
    python3 -B "$p/verify.py" "work/$d/raw.gz"
done
bash "$p/build.sh" work/qd derive
python3 -B "$p/verify.py"
```

The script verifies the published library hashes from the plain JSON probe,
combines the probe modules in one binary crate, and captures post-LTO
objects using the earlier capture linker. No final link or execution.
Release, opt-level 3, 16 units, overflow checks, ThinLTO, v0 symbols.
The [log](offline.log) includes both runs and the derive control, which
finds no equal window. The verifier rejects a bit flip at each byte, a
wrong key, wrong calls, a missing relocation and truncation. To regenerate
the record pass `--write` with a capture. Replay uses the saved comparison
inputs. Cross-build checks bind code, unwind, relocation geometry, role,
helper lengths and comparison outcomes, without requiring identical Rust
crate hashes or anonymous data labels.
