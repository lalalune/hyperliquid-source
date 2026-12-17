# RE-012 · Which checkpoints query gossip and which replies decide startup?

Component `node-runtime`, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `043140db1f03cf49f10d462436a5f385ad28abb3`.
The question covers the successful local restore arm, its pre-query guard,
one complete status round and the outer retry edge. Addresses below are ELF VAs.
[Records](records.json) retain file offsets, exact unwind extents and hashes,
selected instruction bytes and operands, signed jump targets, labels,
RELATIVE bindings and altered-branch witnesses.

## Static observations

* The two callers pass a future at +0x90 or +0x58. Stores at 0x2af4772
  and 0x2b41c3f place an adjusted pointer or zero at relative +0x80.
  The initial arm of 0x2adce40..0x2ae00f8 saves this at +0x88.
  After 0x2add95b the materialized state pointer is at +0x90. The future
  also saves copies of the context, including the time at +0x60.
* At 0x2add9ef the tag at state +0x10e8 selects the scheduled freeze.
  Comparing its +0x10f0 against height +0x28 goes to the assertion at
  0x2ade561 for unsigned below and bypasses the rewrite for above.
  Equality logs the frozen-state message, copies height to +0x10,
  increments version +0x18 with saturation, copies +0x30 to +0x20,
  clears the option, writes two more round fields and invokes helpers.
  The comparison later reloads the updated pair through +0x90.
  Field names are supported by the independent #115 [Context captures](../RE-009-node115-locus-context-root-captures/README.md)
  and [scheduled freeze reader](../RE-017-node115-local-scheduled-freeze-option/README.md).
* The floating constants at 0x458f28 and 0x458d80 are 540 and 840
  seconds. The latter follows the rewrite. At 0x2addc67 the saved
  pointer comparison sets +0xf88. Zero takes the validator route at
  0x2ade132 regardless of the time. Otherwise the context deadline
  goes through slots 0x64e0f70, 0x64e0f78 and 0x64e0aa0. The date,
  seconds and nanoseconds comparison against the time from 0x64e0990
  takes the immediate local arm at equality or later. An older
  deadline selects root IPs through 0x2addf90 and 0x2323340.
  The validator path calls 0x3d6dc40. Both store one vector at +0x98
  before the retry setup. The source flag is independent of the freeze.
* At 0x2adcf3c the vector is referenced through +0xb8 and +0xc0,
  the retry delay is 2.0 and the initial count limit at +0xf8 is
  u64::MAX. A fresh map starts at +0x198 on each attempt. The
  +0x1b8 cursor advances four bytes until +0x1c0. The request at
  0x2adee34 uses tag 2, with a 10.0 second outer timer in 0x2ae0100.
  The poll chain reaches 0x2b69d20, 0x26ff210 and the decoder at
  0x2e466b0. Wire 2 with option zero returns inner word 2, option one
  calls 0x2ce1730 and a malformed option returns word 5. At 0x2b6aa60
  word 5 already selects the error arm. The later 0x27 mask at
  0x2adef6f rejects other valid response kinds 3 and 4. The diagnostic
  at 0x605a8e contains exactly 30 bytes. Errors and missing statuses both
  advance the loop without changing the map.
* A successful status carries six words. The formatters at 0x2c7c740
  and 0x2cd5190 identify the optional consensus round at +0, two heights
  at +0x10 and +0x18 and the version/round pair at +0x20. At 0x2adf7a2
  the key is the current IPv4. The small map uses 56-byte entries.
  The 64-entry transition also tests the lookup result. Both equal-key
  paths reach 0x2dbe264, returning the old 48 bytes and replacing all six
  words. A failed repeat leaves the previous success intact.
* At 0x2adf6db count > 1 passes. For exactly one success 0x2adf6fc
  requires the original vector length to be 1. The empty map fails.
  At 0x2adf92a the heights take independent maxima, the hardfork pair
  takes a lexicographic maximum, and the optional round takes its own
  maximum. The failed arm at 0x2adf9b9 eventually copies the delay at
  0x2adfc8b and polls 0x2a90a50. The attempt count is checked again
  at 0x2adebcb. The success arm saves and restores the aggregate
  through +0x140..+0x168.
* Height lag ≥ 20,000 takes priority, then the hardfork height and
  tuple checks run. The validator-only 400-round window uses RDI from
  stack +8, the winning **remote** hardfork round. R12 holds the
  local round. Both additions saturate before the unsigned comparisons.
  Absent consensus round or a round strictly inside the window selects
  the network upgrade message at 0x457b20. The earlier freeze application
  message at 0x60592f belongs to a different branch.

## Implementation and checks

`src/node-runtime/src/local_abci_state.rs` projects the context fields,
selects peers once, retries with a fresh map and separates upgrade
initialization from the checkpoint mutation. The prefiltered status-only
entry retains a minimum of two because it has no original list length.
`peer_sync.rs` reports the native wrong-variant message. The public
snapshot flag and upgrade decision were renamed to express these findings.
The transport and wait callbacks own actual timeouts and cancellation.

[Projection](projection.py) uses the existing integer decoder and private
memory for selected blocks. It checks the equal-key exchange separately,
supplies a sorted map of successful replies, skips I/O, logging, allocation
and date arithmetic, and compares ordinary same-day time tuples. It
checks reached instruction lengths against Capstone. Both independently
built Rust [drivers](compare.rs) receive the same 1,466 synthetic rows.
The guard's past-height failure is checked separately. Each of 15
branch inversions changes at least one result. The verifier also changes
each byte of the eight selected signed table entries in memory.
[Offline log](validation.txt) includes the two driver hashes, distinct
archive hashes, tool versions, runtime tests, earlier missing-module build
failure and the successful retry. Tests use loopback TCP with literal
response bytes. No captured program was run.

## Reproduce at repository root

```sh
p=research/work-items/RE-012-node115-local-status-round
d=work/runtime-gossip-115
export TMPDIR=/dev/shm CARGO_BUILD_JOBS=2
for n in 5 6; do
  dep="$d/build$n/release/deps"
  CARGO_TARGET_DIR="$PWD/$d/build$n" CARGO_PROFILE_RELEASE_PANIC=unwind \
    cargo +1.95.0 rustc --locked --offline --manifest-path src/node-runtime/Cargo.toml \
      --release --lib -- --emit=obj
  rustc +1.95.0 --edition 2024 -O "$p/compare.rs" \
    --extern node_runtime="$(echo "$dep"/libnode_runtime-324c*.rlib)" \
    -L dependency="$dep" -o "$d/round$n"
done
python3 -B "$p/verify.py" "$d"/round{5,6}
export CARGO_TARGET_DIR="$PWD/$d/target"
cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --lib --test cli_and_workspace --test gossip_override --test e2e_node_runtime
```

Select the freshly built rlib if the disambiguator changes. The comparison
covers observed decisions only. No target byte comparison, normalization
mask, helper closure or progress gate is claimed. Calendar overflow, leap
seconds, the checkpoint reader, ancillary exchange resets, IP derivation,
scheduler behavior and exhaustion of the u64 retry counter remain outside
the projection. Which state rows fit in each EVM batch following a gossip
snapshot?
