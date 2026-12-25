# RE-011 #3922 | Receipt recovery failure in reth-rpc-eth-types

Component evm-rpc, worker new24-evm-rpc-625. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `00efe93c37332eb1bddaae5e4ee298a6e3a2415a`. All addresses are ELF VAs.

## Change

The registered 848-byte receipt assembler has two callers. What happens when
recovery fails after a row is found? The [assembly model](../RE-002-i11388-receipt-assembler/README.md)
leaves conversion external. The [receipt lookup](../RE-011-evm-receipt-selection-115/README.md)
traces success and absence. The [Display comparison](../RE-008-node115-foundation-eth-api-error-display/README.md)
covers the enum formatter separately. This packet joins the failure edge across
both dispatch tables and checks each caller's consumption of the result.

In src/reth-rpc-eth-types, utils.rs now supplies receipt_at, prepare_receipt,
their input/output and error types, and four tests. UPSTREAM_CHANGES.md and
the source distinguish the checked-add Location from the unplaced envelope
classifier. lib.rs already exposes utils. fee_history.rs validates percentiles,
uses the sole path dependency node115-fee-history-reward to build and select rows,
and sorts between those calls. Its four tests and the existing envelope test
are included. No dependency change or new fee-history claim.

## Reproduce

Run from the root with the pinned ELF, FDE index, prior assembler records and
bodies.bin, Python 3 with pyelftools and Capstone, and Rust 1.95.0.

```sh
make doctor
make verify
P=research/work-items/RE-011-node115-new24-evm-rpc-625-proof
python3 "$P/verify.py" >work/625-replay.log
cmp "$P/offline.log" work/625-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: doctor and verify passed on base. Replay runs
  `cargo +1.95.0 test --offline --locked -j2 --manifest-path src/reth-rpc-eth-types/Cargo.toml`
  in debug and with `--release` using a temporary target directory under work/.
  Nine tests pass per profile. Only independently compiled Rust runs.
- Runtime logs: [offline.log](offline.log) contains raw instructions, ELF bindings,
  source and target hashes, recomputed offsets and the Rust comparisons.
- Proof of change: the public API probe compares its returned error with the
  extracted signed code and literal. A disposable Rust copy moving error propagation
  below accumulation panics on the overflow fixture and fails the precedence test.
  Flipping the high byte of the actual 16-byte marker and the low bit of Display
  table entry 2 independently breaks the two corresponding comparisons.

## Observations

The verifier checks nine actual FDE records against the index, then decodes
selected instructions from their starts. At 0x2a279db only an unsigned in-range
index selects a row. Null input to 0x2316480 writes the high-bit sentinel.
The missing arm reaches 0x2a2784d (2). The populated path calls via 0x64e2248.
At 0x171f808 recovery precedes any prefix walk. A return byte of 1 takes the
error path. For example, a null detail pointer branches straight to 0x171f861,
which writes byte 2 before calling through 0x64e2238.

At 0x5bdbf30 table 0x941b08[2] leads to 0x5bdbf5a. The original tag pointer
goes to 0x5bd7df0 via 0x64e2288. Table 0x940e64[2] leads to 0x5bd803d,
passing 29 bytes from 0x941141 through vtable 0x64bef98 + 24 to 0x5bdbd40.
The normal formatting path stores the string at +24 and the packed word at
+48. Its low dword is 5 and its signed high dword is -32602, also seen at
0x454470 in the [limits analysis](../RE-011-i3922-get-logs-limits/README.md).
The assembler copies the 56-byte payload at +16 and sets a 128-bit 2.

Both callers compare all 16 bytes with 0x452990. Equality takes the branch at
0x294d215 in the [block mapper](../RE-011-i3922-block-receipts-mapper/README.md)
and falls through at 0x2a27d65 in the transaction lookup. The latter preserves
the final payload word at stack +0x1010 and jumps through 0x2a273c8 (3) to
0x2a27853, distinct from the missing arm. On recovery success 0x171f960
checks the prefix sum for carry, 0x171f9b5 clamps gas subtraction on borrow,
and 0x171fa7a calls the builder. Tests include zero ordinal, exact end, multiple
rows, borrow, exhausted prefix and synthetic overflow with both recovery results.

## Interpretation and limits

The inferred RPC error is -32602, `invalid transaction signature`. The Rust
projection accepts an external recovery result and uses logical fields. It
does not implement signing, native layout, cleanup, allocation, serialization,
or integration into the outer server. Oversized counts test arithmetic only.
A follow-up could trace the transaction future's tag 3 through final serialization.

The prior independent body remains 789/848 raw equal, 788/788 outside 15
four-byte ELF relocation fields. The replay rechecks its stored object excerpt,
without rebuilding that older harness. The new standalone utils.rs Display
builds twice with rustc +1.95.0 --edition=2024 --crate-type=lib -O --emit=obj.
Its 21 bytes repeat, with two unresolved relocations. The literal and five-byte
length instruction agree with the target arm. The helper dispatch differs
(Formatter::write_str versus a vtable jump). No normalization or whole-function
identity claim for new code. No new registerable window, registry or gate change.
