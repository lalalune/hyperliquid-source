# RE-002 #11388: receipt assembler at 0x171f7e0 (`reth-rpc-eth-types` fork, `utils.rs`)

- Component ID: evm-rpc (dependency-tagged `vendored-crates`; private fork `z_forks/reth-rpc-eth-types`)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Base commit: `3eb0fae87c`. All addresses are ELF link-time VAs. Ends are exclusive.
- Claim status: observation (byte comparison) plus inference (layouts and names)
- Scope: the 848-byte function `[0x171f7e0, 0x171fb30)`, one of the two open
  `reth-rpc-eth-types` functions listed in #11388. Excluded: its callees, the 8,013-byte
  fee-history function `0x2a1fd20`, linking and whole-module equivalence.

Question: can a Rust model of the published function, built with rustc 1.95.0 and ThinLTO, give
this function's bytes outside relocation fields?

## Reproduce

From the repository root on Linux x86-64, with crates already in the local Cargo cache
(`bytes 1.11.1`, `tikv-jemallocator 0.6.0`). The build uses `--frozen` and fetches nothing.

```sh
p=research/work-items/RE-002-i11388-receipt-assembler
python3 "$p/verify.py"        # 3 offline builds, compare, require committed records.json/bodies.bin
python3 "$p/register.py"      # registry window and evidence pins
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`verify.py --write` regenerates `records.json` and `bodies.bin`. `register.py --apply`
writes the window. [offline.log](offline.log) has the tool versions (rustc 1.95.0 59807616e,
LLVM 22.1.2, cargo 1.95.0, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33), the lockfile
hash and the full verifier output. The probe and the node are never executed.

## Evidence (observations from #115)

- Boundaries: the `.eh_frame` FDE at 0x171f7e0 spans 848 bytes and has a `.eh_frame_hdr`
  entry. Its CIE is `zPLR`, with personality slot 0x64efa28, and it carries a 60-byte LSDA.
- Caller: the indirect call at 0x2a27cf5 goes through RELATIVE slot 0x64e2248, which
  points to this function
  ([RE-011 receipt selection](../RE-011-evm-receipt-selection-115/README.md)).
- ABI: RDI is the result. RSI is the transaction. RDX points to 0x78 bytes of metadata, with
  the ordinal at +0x40. RCX points to the selected 40-byte receipt, which is owned and
  dropped on error. R8/R9 are the block's receipt slice (40-byte stride).
- Signer recovery: direct call to 0x1756b90. Its 24-byte result has a tag byte at +0, a
  20-byte address at +1, and an `Option<Box<dyn Error>>` at +8/+0x10. On error the
  function drops the box inline (jemalloc `sdallocx`, GOT 0x64df4a0 -> 0x635de30) and writes
  tag byte 2 into a large error temporary. It passes that by pointer to 0x5bdbf30
  (GOT 0x64e2238). It stores the 56-byte result at +0x10 of the output and the 128-bit
  value 2 at +0. It then drops the receipt's `Vec` of 80-byte logs inline.
- Receipt walk, inlined from `z_forks/reth-rpc-eth-types/src/utils.rs`: it walks at most
  `ordinal` rows, keeps the last row's +0x18 word and sums the +0x10 words with a checked
  add. The overflow Location 0x640eb38 is `utils.rs:19:13`, and the panic goes through
  GOT 0x64df520 -> 0x1681da0. Ordinal 0 or an empty slice gives (0, 0). Per-transaction gas
  is `selected+0x18 - prior` with the borrow clamped to zero (`sub`/`cmovae`). Unlike the
  addition, this subtraction cannot panic.
- Builder: direct call to 0x16c1830 with a 0xd0-byte input. Its layout is meta at +0,
  receipt at +0x78, transaction pointer at +0xa0, signer at +0xa8, gas at +0xc0 and log
  index at +0xc8. The call also passes a pointer to a 16-byte zero value aligned to 16.
- Unwind paths: 0x171af90 (receipt drop), 0x171a250 (log drop), `_Unwind_Resume`
  0x63f0a50 and GOT 0x64df4c0 -> 0x1680cab.

## Implementation and comparison

[harness/](harness/) follows published reth and alloy source in part. An earlier version of this packet called it an
independent model without upstream reth code. That claim is withdrawn:

- [utils.rs](harness/z_forks/reth-rpc-eth-types/src/utils.rs) is `calculate_gas_used_and_next_log_index` of reth
  v2.4.1, `crates/rpc/rpc-eth-types/src/utils.rs` (https://github.com/paradigmxyz/reth). 5 of its 8 code lines are equal.
  The other three differ only in the receipt type and in field access instead of accessor calls. Upstream has the log
  addition on line 19, column 13 as well.
- In [src/lib.rs](harness/src/lib.rs), 20 of 73 code lines equal lines of reth or alloy 2.5.0. They are field lists:
  `BlobParams` (alloy-eips), `Meta` (`TransactionMeta` of alloy-consensus), `Input` (`ConvertReceiptInput` of reth), logs
  and receipts. The functions in this file are project code.

The counts leave out white space, comments, attributes and very short lines. The node's exact reth revision is not
established. How the text came into the harness is not recorded. reth and alloy are MIT OR Apache-2.0. The MIT texts are in
[harness/](harness/LICENSE-reth-MIT) and the adapted parts keep those terms. The byte comparison is unchanged. For the
receipt walk it confirms published code, not an independent reconstruction.

[src/lib.rs](harness/src/lib.rs) declares the layouts above and asserts them at compile
time. [utils.rs](harness/z_forks/reth-rpc-eth-types/src/utils.rs) keeps the walk on line 19,
column 13. [ext/](harness/ext/src/lib.rs) is a separate crate, so the error conversion is a
GOTPCREL call. Build settings: opt-level 3, ThinLTO, overflow checks, `-Csave-temps`.

Result ([records.json](records.json), [bodies.bin](bodies.bin)):

| Build | Body | Raw equal | Outside 15 relocation fields |
|---|---:|---:|---:|
| 4 codegen units (registered) | 848 | 789 | 789 / 789 |
| 16 codegen units (repeat) | 848 | identical object bytes | |
| 2 codegen units (control) | 848 | | fails at +49, +51 |

- Relocation fields: all 15 are zero in the object. Each one decodes in #115 to the
  destination listed above: five direct calls, nine GOT operands with their RELATIVE values,
  and one Location LEA whose path, line and column the verifier reads from #115.
- Unwind record: the CIE matches apart from its PC32 personality field. The CFI program
  and all 60 LSDA bytes also match.
- Helper: the probe's receipt drop glue matches 0x171af90 (239 bytes) outside relocations.
  Another packet already registers that window, so it is a check only and adds no credit.
- Controls:
  - In the 2-unit build, signer recovery lands in the host's codegen unit. The tag test then
    becomes `cmpb $0; je` instead of the target's `cmpb $1; jne`. Moving `recover` into
    its own module, and so into another unit, is what produces the match.
  - A one-bit flip at +49, a one-byte target shift and an unmasked first relocation field
    each fail.

Layout findings from the model are inferences, not names from the binary. They include:

- The 0x78-byte metadata declared as hash, index, hash, number, two `Option<u64>` and
  timestamp gives the ordinal at +0x40 and the block number at +0x68.
- Declaring the builder input as receipt, recovered pair, gas, log index and meta gives the
  target's store order.
- A 16-byte-tagged `Option<u128>` first field explains the 128-bit error niche.

## Results and limitations

One window, 848 bytes: relocation-qualified, dependency-tagged and registered in
`research/byte-windows/evm-rpc-i11388-receipt-assembler.json`. No gate changes.

Still unknown:

- the upstream identity and names
- whether the host belongs to the fork or to first-party code that inlines `utils.rs`
- the true size of the error enum (any size from 72 to 168 bytes gave the same frame)
- the output and builder types beyond the bytes this function touches
- recovery `0x1756b90`, the builder `0x16c1830` and the converter `0x5bdbf30`
- the linked layout

Next question: does the same model approach reproduce the 8,013-byte fee-history function
0x2a1fd20 in the same fork?
