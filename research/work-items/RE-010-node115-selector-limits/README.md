# RE-010 · Batch and transfer selector limits

**Input** is the Linux x86-64 node #115 at `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet follows five entries of the selector at `0x2bdb5b0..0x2bdb911`
through its relative table at `0x60a080`. It is independent of the three
router bodies compared in `RE-010-node115-dispatch-switches`.

## What survives a length error?

The shared error code is `0x158`. On failure the selectors store the
address of the offending header at return offset +8. The borrowed header
remains available to the caller in `src/action-dispatch/src/limits.rs`
through `TooLong`. No raw pointers from a captured object are dereferenced.

| Index | Handler | Target FDE, end excluded | Success callee | Raw equal | Equal outside relocations |
| ---: | --- | --- | --- | ---: | ---: |
| 2 | BatchModify | `0x2cf0440..0x2cf049a` | `0x2784740` | 86/90 | 86/86 |
| 3 | Cancel | `0x2608ee0..0x2608f36` | `0x27852b0` | 83/86 | 82/82 |
| 4 | CancelByCloid | `0x250f370..0x250f3c7` | `0x2785a10` | 84/87 | 83/83 |
| 69 | SendAsset | `0x246d020..0x246d09a` | `0x2c36940` | 119/122 | 118/118 |
| 81 | AgentSendAsset | `0x2392180..0x23921fa` | `0x2c36940` | 119/122 | 118/118 |

* Each table entry adds eight to the tag pointer before the call. All
  offsets below are relative to that payload.
* The row selectors load the count at +0x10. From 10,001 rows upward the
  error points to the input itself. A valid input supplies the data pointer
  at +8, that pointer plus count times stride, and the unchanged context.
  The three strides in table order are 80, 16 and 20 bytes.
* The transfer selectors compare the three byte lengths at +0x28, +0x40
  and +0x58 with 101. The first failed check returns the corresponding
  header at +0x18, +0x30 or +0x48. On success they pass all three data
  pointer and length pairs to one resolver, in field order.
* The capped length in `reached` preserves the unsigned branch against the
  first rejected value in the original. A direct comparison with the maximum
  produced equivalent bounds and a different immediate and condition code.
  No instruction or constant is masked for that difference.

## Method and limits

The verifier checks the input digest first, uses actual .eh_frame extents,
decodes the selector edges and reads entire STT_FUNC sections from an
independent rustc 1.95.0 ELF object. Each match uses one actual PLT32
relocation (four bytes, addend -4). It resolves and checks the captured
call target at that operand. Each success callee has its own FDE.
`rebuilt.hex` holds all four complete source bodies. The two disjoint
transfer windows reference a single Rust body. `records.json` retains all
five comparisons with hashes, raw differences, offsets and relocation symbols.

For the five selected target functions, 0 are raw-equal, 5 match only with
relocations accounted for, and 0 remain unmatched. Raw equality is 491/507
bytes. Equality outside the five operands is 487/487 bytes. These are
additional selector callees outside the 105-FDE dispatch map. No gate
changes follow. The destination implementations, semantics of opaque fields,
full payload types, linkage, exception metadata and larger selector remain
separate questions. Rust types model only the observed projections. The
harness makes the external call signatures visible to the compiler.

## Reproduction

Run from the repository root. The verifier imports the static ELF readers
from the sibling dispatch packet and the repository tools. Its default
mode rebuilds and compares both stored files. `--write` regenerates them.
Only local Rust tests are executed.

```sh
python3 research/work-items/RE-010-node115-selector-limits/verify.py
python3 -m unittest -v tests.test_action_dispatch_selector_limits_115
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml --test selector_limits
(cd research/work-items/RE-010-node115-selector-limits && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: `validation.txt` records the working tree based on
`043140db1f03cf49f10d462436a5f385ad28abb3`, compiler version, commands and
offline output. Rust tests cover the row cutoff, all eight combinations
of valid and oversized transfer fields, multibyte names and error propagation.
Python controls mutate each of nine length checks and all five call operands.

Proof of change: The five linked table edges, error returns and success calls
are checked by rebuilding the public Rust methods above.

Runtime logs: See `validation.txt`. The captured node was inspected statically.
