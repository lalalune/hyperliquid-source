# RE-012 #3911 | Body progress in the offline frame stream

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Part transport-09. The original probe used dbfef03b4128120ac8ef111e7b7d9f4e9839f319.
The integrated replay uses the event API in 7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db.

## Observations

The existing RE-012-node115-frame-read packet identifies two readers.
This replay independently decodes the relevant .eh_frame records, checks
local branch boundaries in the completion slices and resolves RIP references
to both format strings and the indirect call slots. Addresses are ELF VAs.

* In [0x2b788e0,0x2b79e2e) and [0x5ab4390,0x5ab5b4d), the zero r14
  path adds +0x80 to +0x78 with unsigned saturation and stores +0x78.
  The other branches go to 0x2b79af1 and 0x5ab57fe. An initial verifier
  assumed equal error offsets from the transform calls and failed here.
* At 0x2b79856 and 0x5ab555d the updated value is compared to 4000000.
  Unsigned below skips to 0x2b799e9 or 0x5ab56ed. Fallthrough takes
  addresses of +0x78 and +0x58, references the reading-bytes template
  0x44e70c and warning wrapper 0x43460d and calls via 0x64e0ae8.
* At the join, +0x58 minus the cursor selects completion on unsigned
  below or equal. Otherwise the smaller of the remainder and 4000000
  goes to +0x80 and the ordinary path loops. The +0x50 flag check and
  conditional transform via 0x64e7790 follow the progress decision.

## Interpretation and limits

Together with RE-012-node115-frame-stream-115, this supports reporting
completed wire body bytes and total body length on every qualifying
exact read, even the short final one before a failed transform.
The five header bytes and incomplete requests are excluded. The u32
wire length bounds the adapter's cursor so saturation is unreachable.

The existing src/node115-frame-stream event adapter exposes feed_with_progress.
Existing feed discards notifications. This callback is a local substitute
for the native diagnostic. The two locked path dependencies supply header
admission and chunk planning (node115-tcp-frame-plan) and the capacity
prefixed transform (node115-lz4-decode). No new dependencies.
tests/stream.rs covers frame outcomes, tests/requests.rs tracks started
reads, tests/accounting.rs tracks successful transforms and the new
tests/completed_reads.rs distinguishes completed reads from both counters.
No native timing, formatting, scheduler, error ABI or connection recovery
claim. Only selected normal edges were checked. Cold paths, helper bodies,
relocation targets and whole-function identity remain open. No normalization,
registerable byte windows or gate change.

## Evidence

From repository root on Linux AMD64 with Rust 1.95.0, Capstone 5.0.7
and pyelftools 0.32, run

```sh
p=research/work-items/RE-012-node115-part-transport-09-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py"
```

[offline.log](offline.log) retains selected raw bytes, disassembly, xrefs,
controls and Cargo stdout. The verifier runs the logged locked offline
command with CARGO_TARGET_DIR=$PWD/work/t09-target. It compares Rust
callback traces with intervals derived from the checked cap and predicate.
Changing each private copy from jb to jbe would suppress equality and is
rejected after digest validation. Tests also supply an excessive LZ4 capacity
and EOF within a tail. No captured executable runs.

[before.log](before.log) excerpts the missing-method compile failure with
the new test on 33442bde49da684d88d5f1572f0bed9e17e15c52 before the source
edit, using the same Cargo command ending in --test progress instead of
the test runner arguments. The checkout subsequently fast-forwarded with
no change to this crate.

## Integration

The first test patch added a callback directly. The integrated tests
exercise the existing progress callback and preserve the event sequence
and the later read-deadline handling. This covers a final short chunk,
incomplete reads, a failed transform and EOF during a subsequent read.
The original listener-limit comparison retains its exact pre-callback
input and SHA-256. The tests here run against the current crate.
