# RE-012 #11361 exchangeStatus with omitted Context fields

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The existing offline MessagePack projection in
`src/node115-abci/src/state/state_file.rs` required all 13 Context fields
at source baseline `3cd8446c63d55ccd4a9908f5bf4388fc25984a79`.
That discarded a valid pair of status clocks when a checkpoint left out
fields that the selected #115 reader supplies on completion.

## Target observations

[The raw disassembly check](replay.txt) binds the Context reader and six
helpers to FDEs on the authenticated target. Addresses below are ELF VAs.

* In `0x30d1c60..0x30d3ee7`, six references to the missing-field template
  at `0x4325c4` identify `hardfork_height`, `height`, `time`, `prev_time`,
  `next_oid` and `next_lid`. The Context selector places these at indices
  0, 2, 5, 6, 7 and 8. The older [map analysis](../RE-009-abci-binary-context-115/README.md)
  left the formatter return open. The sole ordinary return of `0x3046740`
  follows the byte store of **6** at `0x30467bd`. Each of the six sites
  compares against 9 and sends a different tag through `0x30d3792`
  to the error store of 2 at `0x30d3c3e`.
* On the successful path `0x30d2ee7..0x30d3221`, the other map fields
  use conditional selection or a masked flag. The height and current
  clock are stored at `+0x28` and `+0x60`. Neither the current clock nor
  the deadline is synthesized.
* For a positional Context, counts 0 through 5 take the initial length
  exits. `0x30d389a` initializes the remaining count to the length minus
  six. At the next three exhausted positions, the caller branches to the
  length formatter with operands 6, 7 or 8. The earlier
  [positional clock packet](../RE-009-node115-positional-context-clock-pair/README.md)
  covers those two clock slots.
* Slot 9 at `0x30d3992` calls the same helper as slots 7 and 8. This
  time, absence selects zero at `0x30d3b46`. Slot 10 similarly selects
  zero at `0x30d3b84`. The slot 11 helper returns the word `0x0209`
  on exhaustion, with tag 9 and flag 2. The caller masks the flag to one
  bit. For slot 12, absence returns the zero presence word selected at
  `0x30d3c5a..0x30d3c62`. The zero remaining count leads to the successful
  result with current time stored at `0x30d3d58`.

## Functional scope

The existing reader now accepts all 128 subsets containing the six
required fields and the five positional lengths 9 through 13, assuming
well-formed selected values. The tests cover all 8,192 field subsets and
all prefixes of the 13-slot sequence. They use the existing named
checkpoint encoder, chain and height checks, nanosecond comparison and
in-process Info API handler. The former all-required rule failed on the
six-field map (mask `0x1e5`) and the nine-field sequence.

The [checkpoint projection](../RE-012-node115-i11361-status-checkpoint/README.md)
still requires map-form Exchange and Locus, the correct chain and height,
both status clocks and no trailing bytes. Unrelated values remain opaque.
The tests exercise field presence on synthetic files with placeholders.
No full checkpoint admission, engine restoration, live HTTP publication,
captured execution, complete target equivalence or gate change is claimed.

## Reproduce

From the repository root, use Python 3 with Capstone 5.0.7 and Rust
1.95.0. The [validation output](validation.txt) includes the failing
baseline and the passing patched source.

The [standalone probe](probe.rs) records the baseline experiment at
3cd8446c63d, where the bridge required only the two local libraries.
After the summary gained another dependency, we ran the integration
test through the complete hl-node crate at 90b7d4b8ff2. Use that route
for current builds with the node's native build dependencies available.

```sh
set -eu
p=research/work-items/RE-012-node115-i11361-status-context
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff -u "$p/replay.txt" -
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
export CARGO_TARGET_DIR="$PWD/work/i11361-status-context/target"
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test exchange_status_checkpoint
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_file --test state_file_forms --test state_times
cargo test --offline --locked --manifest-path src/info-api/Cargo.toml --test exchange_status_clocks
```

[The verifier](verify.py) reports the selected instructions and rejects
16 changed branch, result or tag encodings in memory. The bitmap and
sequence counts describe the source tests and the inferred accepted
shapes, with the value and framing limits above.
