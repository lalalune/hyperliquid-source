# RE-005 #3912: delayed EVM payload newtype adapter

Component: action-wire. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `2d65fbbc2e27abef5b81df19bac953bd982b7eb6`. Precommit fetched reference: `ee38fbde8dec62a8a014d28f7267553dfddc16a7`.
Static analysis only. New MIT schema wrapper and tests instantiate licensed
serde/rmp-serde code and the repository's independent FixedBytes implementation.
No target execution, emulation, signing, shared-source edits or gate changes.

## New result and overlap

The previous worker commits `07ef3a979`, `96db03a06` and `bb9724389` were
inspected through `git log --all` and their packets. The last is preserved on
its original branch: its MessagePack broadcaster map adapter delegates the
EVM payload to `0x47aaa80`, but does not reconstruct that callee. This packet
supplies a fresh source comparison for the **entire 608-byte callee** plus
its complete jump table and EOF data. It does not repeat the parent map adapter
or JSON dispatch work. It needs no unmerged packet at replay time.

The base catalogue has no comparison for `0x47aaa80`. Its 20-byte counterpart
`0x479cce0` already has `node115-alt-decode5-479cce0`, so it was excluded.
`0x4a683a0` already has a separate generic dependency comparison; that does not
close the new build's dependency mismatch below. The seed catalogue has no
inferred-address seeds. Component allocation and existing matches guided the
search; original FDEs and caller instructions establish ownership.

## Binary evidence and source comparison

All addresses are original ELF VAs; replay derives file offsets. `.eh_frame`
and `.eh_frame_hdr` independently agree on `[0x47aaa80,0x47aace0)`. Complete
instruction bytes, direct CFG edges, switch destinations, caller edges and
context FDE hashes are in `observations.json`. Capstone formatting strips
trailing spaces. The `.text` E8 scan is only a prefilter: replay decodes each
candidate from its owning FDE before accepting it. Indirect callers are not
claimed complete.

The sole validated direct E8 xref is `0x5472432` in map adapter
`0x5472380`; that adapter passes the nine-byte name `EvmTxHash` at
`0x93ea98` to this reader. The callee compares its supplied name to the
ten-byte `_ExtStruct` sentinel. This identifies the rmp-serde 1.3.0
`deserialize_newtype_struct` implementation, also visible in the licensed
repository vendor source at `src/node-runtime/vendor/rmp-serde-1.3.0/src/decode.rs`.
The new `EvmTxHash(FixedBytes<32>)` derive instantiates that complete adapter.
The source schema name is grounded in this call, not guessed from proximity.

| Comparison | Result |
|---|---|
| Source / target body extent | 608 / 608 bytes |
| Raw-equal bytes | 590 / 608 |
| Compiler relocation fields | five 4-byte fields, 20 bytes total |
| Bytes outside those fields | 588 / 588 equal |
| Fresh builds | two identical complete body hashes and comparison records |
| Jump table | all 18 signed-i32 destinations agree, 72 bytes |
| EOF descriptor | complete 24-byte object, including its resolved pointer |
| Descriptor pointee | all 27 bytes equal: `failed to fill whole buffer` |

Only real compiler PC-relative relocations at body offsets 54, 176, 236, 289
and 528 are excluded from direct byte equality. Their destinations are checked:
normal payload reader `0x4a683a0`, EOF descriptor `0x6497718` twice, jump table
`0x7e7b6c`, and extension payload reader `0x4e2f7a0`. No arbitrary immediate,
branch, padding or opcode masks are used. The source object's jump-table
relocations must target the adapter's code section and reproduce every target
instruction offset. Descriptor fields are exactly pointer, 27 and 37;
its pointer resolves through the original RELATIVE relocation to `0x90e37c`.
This compares data values and relationships, not absolute linked addresses.

The ordinary `EvmTxHash` name bypasses the extension-marker path and calls
`any_inner<FixedVisitor<32>>` with flag 1. This is a concrete distinction:
MessagePack extension markers are not enabled just because the payload type
has a newtype name. The dormant `_ExtStruct` path takes/clears the cached marker,
recognizes ext8/16/32 and fixext1/2/4/8/16, reads wide lengths big-endian, and
forwards an extension deserializer. The 18-entry table covers markers c7..d8;
non-extension entries land in the type-error path. Truncated wide lengths
consume the available bytes. The common return writes success tag 0 with
32 bytes at +1, or error tag 1 with 32 error bytes at +8. Padding remains
unspecified. These are observations of this adapter, conditional on child results.

## Replay and independent controls

From the repository root, without arguments:

```sh
python3 -B research/work-items/RE-005-i3912-action-wire-ownership-evm-newtype/replay.py
```

Replay authenticates the target and retained observations, builds the source
**twice from empty target directories**, compares the entire emitted helper and
data objects, runs three Rust tests, and rejects thirteen corruption controls.
It writes only temporary directories under ignored `work/`, removes them on
completion, and does not rewrite tracked files. `--record` is explicit evidence
regeneration only. Python optimizations do not disable checks (`need` raises).
Rust is pinned to 1.95.0, release opt-level 3, overflow checks enabled, ThinLTO,
`-C save-temps -C symbol-mangling-version=v0`; Cargo is offline, locked, at most
two jobs. `probe/Cargo.lock` pins real dependencies. The prior MIT
`RE-011-alt-evm-decoders/harness/p` crate is a path dependency, not a copied
inferred source. Source/input hashes and exact versions accompany validation.

Corruptions bypass the ELF digest gate and change name-length/branch operands,
both call displacements, switch bounds, a non-relocation instruction byte,
first/last table entries, descriptor length/text/relocation, caller name, and
FDE end. Half-open ownership is separately checked at start/interior/end.
Rust tests exercise all 256 one-byte markers; byte lengths 0..40 under bin8,
bin16 and bin32; all proper prefixes of valid binary/hex records; fixed-width
array/hex forms; and a wrong hex prefix. These are **local source regression
checks**, not target execution or evidence of complete target input acceptance.

## Remaining gaps

This closes one complete helper's instruction comparison and its two data
objects, with a caller-backed owner. It is a public dependency instantiation;
it is not 608 newly recovered first-party bytes or full linked identity.
The normal and extension source callees are respectively 1,984 and 829 bytes;
the original FDEs are 2,058 and 419 bytes. Those extent mismatches are explicitly
reported, never truncated or masked away. Symbol/argument roles bind the calls,
but callee equivalence, payload validation, error allocation/unwinding and
whole-envelope acceptance are still open. No whole-node denominator changes.
The next bounded target is the 419-byte extension FixedBytes reader or a
source reconstruction that closes the normal payload reader's build mismatch.

`make doctor verify`, `make -j2 reproduce`, and focused replay passed.
Full-suite/catalogue integration remains with the coordinator. `validation.txt`
retains exact checks and development failures; verbose logs remain in
`work/worker15-round7/`.
