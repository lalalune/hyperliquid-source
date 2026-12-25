# RE-009 #3910 · EvmBlocks named MessagePack values

Storage, Linux x86-64 node #115, `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `1a44c5446b56342ae2f52e78b93bf332fdf78dd0` plus the source hashes in
[offline.log](offline.log). The question is how to write the value of an
already materialized `ArchiveRow` for kind 23 at `0x5828a30`.

## Observations

[verify.py](verify.py) checks the pinned ELF, actual FDE initial PCs and
extents, whole-range instruction decoding, selected calls and jump tails,
RELATIVE slots, literal addresses and lengths, relative switch tables
and individual instruction bytes. [records.json](records.json) records 83
FDE extents, 120 literal loads, 234 selected transfers, four tables and 79
instruction checks. Addresses are virtual and ends are exclusive.

| Records group | Values in each row |
|---|---|
| fdes | end, FDE address, FDE SHA-256, code SHA-256 |
| fields | load PC, literal address, length PC, text |
| edges | transfer PC, mnemonic, destination, optional slot |
| switches | enclosing start, table load PC, ordered destinations and labels when checked |
| sites | enclosing start, instruction bytes, decoded operation |

Offsets in the following account refer to this target alone. The traces
cover selected paths. Other control-flow and call edges remain unexamined.

- `0x5b579af` calls `0x5828a30`. At `0x5828bf6` the kind byte at
  `+0x40` is compared with 23. Bit 23 of `0x1c800000` is set. The
  selected path stores `0x01000400` at writer +8 and clears +12. This
  puts 0 at +10 and 1 at +11. The call at `0x5828d26` reaches
  `0x5af60d0..0x5af62e5`, where +11 selects a map of five fields. The
  compact call at `0x5828c54` uses `0x400` and the array branch.
  `src/node115-db/src/db_hub.rs` names kind 23 `EvmBlocks`, prefix `Eb`.
- The five keys in order are `block`, `receipts`, `system_txs`,
  `read_precompile_calls`, `highest_precompile_address`. The last
  always writes either a 20-byte binary value or nil. See
  [the outer writer](../RE-011-evm-archive-rmp-5af60d0/README.md)
  and [the earlier harness](../RE-011-node115-evm-block-writers/README.md).
- `0x5af7a60` clones and calls through `0x64e22d0` to
  [the block conversion](../RE-011-node115-evm-block-wire-176b890/README.md).
  A completed cell at +0x300 supplies the halves at +0x309 and +0x319.
  Otherwise `0x176eca0` runs before the same two loads. The result is
  a single `Reth115` variant. Its `0x5b60fa0` writer writes the header's
  32-byte hash at +0x300 before the header fields. Header writer
  `0x5ae0e20` counts presence bits for eight optional fields in addition
  to 15 mandatory fields. The ommer loop at `0x5274900` calls that same
  plain header writer. Withdrawals take nil or a list of four-field
  records at `0x5abb550`.
- The signed writer `0x5b63fb0` uses a binary three-item signature
  tuple (32, 32, 8 bytes) followed by the transaction. The system
  writer `0x5af6860` shares the transaction dispatcher `0x5b6c070`.
  System receipt and sender absences each write nil. Tables
  `0x93e28c` and `0x93e1d4` select the same five labels in the same
  logical order, Legacy, Eip2930, Eip1559, Eip4844, Eip7702. The
  transaction uses a variant map and the receipt uses a bare string.
  The Legacy count at `0x5b5ea8e` is seven minus the borrow from the
  optional tag comparison. The absent arm skips `chainId`. Binary
  receipt logs call `0x50b4430`, which nests `topics` and `data`
  under the outer `data` key.
- Eip7702 reaches `0x5b69490`, `0x52818e0`, then `0x5b64580`.
  It writes six fields in order, `chainId`, `address`, `nonce`,
  `yParity`, `r`, `s`. At `0x5b646c6` a byte at +0x7c is zero
  extended. At `0x5b646fb` the unsigned integer helper `0x57d00b0`
  emits a positive fixint through 127 and calls `0x57d0250` for
  128–255 (marker `cc`). This differs from binary-encoded quantities.
  On [the archive reader](../RE-009-node115-archive-block-payloads/README.md)
  the Eip7702 arm at `0x1bf4160` reaches `0x1a7f5d0`. The literal
  comparisons in `0x180dd00` select field 3 for `yParity`, whose table
  cell selects `0x1a7f999`. Map and sequence paths at `0x1a800ea` and
  `0x1a81090` call slot `0x64dfea8` targeting `0x14bae70`, with
  range checks against 256 and 255.
- `0x4daa4e0` selects the tree or deque iterator, the latter with
  stride 56. Both feed `0x527d660`. Outer and inner collectors
  `0x527d660` and `0x527f000` call the array-length writer and
  emit `92` for each pair. The buffered pair paths at `0x527da89`
  and `0x53138c0` also emit `92`. Inputs are `input` plus
  `gas_limit`. Table `0x93d280` selects `Ok`, `OutOfGas`,
  `Error` or `UnexpectedError`. Only `Ok` writes a variant map
  containing `gas_used` and `bytes`.

## Implementation and limits

`src/node115-db/archive-block/{lib.rs,wire.rs,transaction.rs}` derive
Serde serialization for the existing wire records. `ArchiveRow::encode_named`
borrows the row and calls the pinned rmp-serde 1.3.0 `to_vec_named`,
returning its `Result`. The API starts after block conversion with an
already supplied seal and signed transactions. It preserves the seal.
The node's lazy hash computation, admission checks, signature validity,
storage error policy and database submission are outside this API.
Transaction records derive `Clone` so a caller can separately run the
existing checked conversion.

`UniqueMap` serializes the existing `L1Map` iterator as an ordered
sequence of pairs. This relies on the existing sorted unique-key
invariant from construction or decoding. It does not repair arbitrary
manually constructed backing collections. The Eip7702 list uses a
private six-field wire adapter while preserving the public Alloy type.
Alloy eip7702 0.6.4 flattens its authorization, uses a binary U8 parity
and its helper rejects the positional form. The target reader accepts
an unsigned byte independent of later signature validity. Removing the
adapter reproduces the failure in the control run. Serializing parity
255 directly through Alloy produced `c4 01 ff`. The wire adapter emits
`cc ff`, matching the two-byte path above.

The independently assembled MessagePack expectations in
`tests/encode.rs` cover a whole row, every strict prefix, altered
variant, all five transaction variants, asymmetric big-endian fields,
both signature parity values, absent Legacy chain ID, creation, access
and authorization lists, missing or invalid parity, full optional
headers, ommers, withdrawals, receipts, system transactions, all four
precompile results and both map levels at 1, 64 and 65 entries.
Empty maps, absent terminal address and mismatched seals are exercised
using an independent RLP fixture. The clean default suite passed 32
tests and the release encoder suite passed nine. These synthetic offline
checks and static observations give bounded wire evidence. No captured
program ran. No live database comparison, compiler byte match, ownership
registration or component gate change is claimed.

## Reproduction

Run from the repository root with Python 3, Capstone 5.0.7, the pinned
node and the vendored Rust dependencies. Use a fresh dedicated target
directory to isolate the build from controls.

```sh
p=research/work-items/RE-009-i3910-archive-encode
u=src/node115-db/archive-block
python3 -B -O "$p/verify.py"
export CARGO_TARGET_DIR="$PWD/work/archive-encode-positive" CARGO_INCREMENTAL=0
cargo +1.95.0 test --locked --offline -j 1 --manifest-path "$u/Cargo.toml"
cargo +1.95.0 test --locked --offline -j 1 --manifest-path "$u/Cargo.toml" --release --test encode
rustfmt +1.95.0 --edition 2024 --config skip_children=true --check "$u/lib.rs" "$u/wire.rs" "$u/transaction.rs" "$u/tests/encode.rs"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`verify.py --write` regenerates the static records. The default command
compares them byte-for-byte. For a negative build in a disposable copy
of the checkout, remove only the `#[serde(with = "authorization_list")]`
attribute from `transaction.rs` and use a second fresh target directory.
Run `--test encode authorization_parity_is_an_integer_in_both_input_shapes`
and expect a sequence type error. Static controls change an expected
literal or a recorded destination in disposable copies.
