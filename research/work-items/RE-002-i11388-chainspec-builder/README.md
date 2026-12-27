# RE-002 #11388: chain-spec builder at 0x5bccf90 (`reth-chainspec` fork, `spec.rs`)

- Component ID: evm (dependency-tagged `vendored-crates`; private fork `z_forks/reth-chainspec`)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Base commit: `9ec5f3d02e`. All addresses are ELF link-time VAs. Ends are exclusive.
- Claim status: observation (byte comparison) plus inference (layouts and names)
- Scope: the 2,645-byte function `[0x5bccf90, 0x5bcd9e5)`, the only `reth-chainspec` function
  that #11388 lists as open. Excluded: its callees (all registered by other packets except
  the genesis-header maker 0x5bcd9f0), linking and whole-module equivalence.

Question: can a Rust model of the published function, built with rustc 1.95.0 and ThinLTO, give
this function's bytes outside relocation fields?

## Reproduce

From the repository root on Linux x86-64, with crates already in the local Cargo cache
(`bytes 1.11.1`, `once_cell 1.21.4`, `tikv-jemallocator 0.6.0` and its build dependencies,
checksums in [harness/Cargo.lock](harness/Cargo.lock)). The build uses `--frozen` and fetches
nothing.

```sh
p=research/work-items/RE-002-i11388-chainspec-builder
python3 "$p/verify.py"        # 3 offline builds, compare, require committed records.json/bodies.bin
python3 "$p/register.py"      # registry window and evidence pins
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`verify.py --write` regenerates `records.json` and `bodies.bin`. `register.py --apply`
writes the window. [offline.log](offline.log) has the tool versions (rustc 1.95.0 59807616e,
LLVM 22.1.2, cargo 1.95.0, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33), the lockfile
hash and the full verifier output. The probe and the node are never executed.

## Evidence (observations from #115)

- Boundaries: the `.eh_frame` FDE at 0x5bccf90 spans 2,645 bytes and has a `.eh_frame_hdr`
  entry. CIE `zPLR`, personality slot 0x64efa28, 100-byte LSDA. Frame 0x19b8 bytes with a
  stack probe store at the first page.
- Input `RSI` is the 0x3b0-byte builder: `Option<Genesis>` at +0 (None is the 128-bit value 2,
  compared against .rodata 0x452990), `Option<Chain>` at +0x370 (None is tag 2), hardforks at
  +0x380 (vector of 72-byte rows, then a `BTreeMap<&str, condition>` whose root is +0x398).
- Paris lookup: an inlined B-tree search compares the key `"Paris"` (0x45a5af, 5 bytes) with
  `memcmp` (GLOB_DAT slot 0x64dfb50) and a length tie-break. Leaf keys are at +0, values
  (56 bytes) at +0xb8, `len` at +0x322 and edges at +0x328. A value tag below 2 is the TTD
  condition; it yields `Some((value+0x10, value+0x18..+0x38))`. Tag 6 is the absent case.
- Panics: `expect_failed` (GOT 0x64df770 -> 0x1680bd0) with "The genesis is required"
  (0x940a8c, 23 B, Location 0x64be3f8 = `z_forks/reth-chainspec/src/spec.rs:1220:36`) and
  "The chain is required" (0x940aa3, 21 B, Location 0x64be410 = `spec.rs:1222:31`). The genesis
  check runs first.
- Genesis header: `make_genesis_header(&genesis, &hardforks)` via GOT 0x64ec230 -> 0x5bcd9f0
  (0x300-byte result), copied into a 0x330-byte sealed header whose +0x300 word and +0x308 byte
  are zeroed (an unset once-cell; the sealing helper 0x5bd43f0 writes 2 and 1 instead).
- `..Default::default()` is inlined: default genesis (chain id 1, Bytes static vtable 0x64be428,
  27 zeroed option tags, two option tags of 2), default header (empty-ommers hash
  0x457d80 and empty-root hash 0x457c40, both read from .rodata and checked byte for byte), a
  sealed default header via the direct call 0x5bd43f0, Chain tag 0 value 1, base-fee
  parameters (tag 0, 8, 2), blob parameters (3338477/1/3/6/6/0, 5007716/1/6/9/9/0,
  5007716/1/6/9/6/8192, empty schedule) and prune limit 20,000 at +0x868.
- The output is 0x870 bytes: genesis +0, chain +0x370, header +0x380, Paris pair +0x6b0, base
  fee +0x6e0, hardforks +0x710, blob parameters +0x740, deposit contract (None) +0x820, prune
  limit +0x868. The unused default genesis, header bytes and hardforks are dropped:
  0x5bce4d0, an inline Bytes vtable call, then 0x5bcf6e0, inline jemalloc `sdallocx`
  (GOT 0x64df4a0 -> 0x635de30) and 0x5bd2f30. Unwind paths call 0x5bce4d0, 0x5bce700,
  `_Unwind_Resume` 0x63f0a50 and GOT 0x64df4c0 -> 0x1680cab.

## Implementation and comparison

[harness/](harness/) follows published reth and alloy source. An earlier version of this packet called it
an independent model that uses no upstream source, and said that none was on the build box. That claim is
withdrawn: 13 of the 15 code lines of `spec.rs` equal reth's `crates/chainspec/src/spec.rs`
(https://github.com/paradigmxyz/reth, main as read on 2026-12-26), and 195 of the 308 code lines of `types.rs`
equal lines of reth, alloy-genesis, alloy-consensus or alloy-hardforks (white space, comments, attributes and
very short lines left out). How the text came into the harness is not recorded. reth, alloy and alloy-hardforks
are MIT OR Apache-2.0; the MIT texts are in [harness/](harness/LICENSE-reth-MIT) and the adapted parts keep those terms.
The byte comparison is unchanged. The match confirms published code in the fork, not an independent reconstruction.

[types.rs](harness/src/types.rs) declares the data in field orders chosen so
that rustc's own layout gives the #115 offsets, and [lib.rs](harness/src/lib.rs) asserts them at
compile time. [spec.rs](harness/z_forks/reth-chainspec/src/spec.rs) holds `build` with the two
`expect` calls on lines 1220 and 1222 at columns 36 and 31. The header maker and header hash are
`extern "Rust"` declarations defined in [ext/](harness/ext/src/lib.rs), so both are GOTPCREL
calls. Build settings: opt-level 3, ThinLTO, overflow checks, `-Csave-temps`.

Result ([records.json](records.json), [bodies.bin](bodies.bin)):

| Build | Body | Raw equal | Outside 35 relocation fields |
|---|---:|---:|---:|
| 16 codegen units (registered) | 2,645 | 2,543 | 2,505 / 2,505 |
| 8 codegen units (repeat) | 2,645 | identical object bytes | |
| 4 codegen units (control) | 2,531 | | size differs |

- Relocation fields: all 35 are zero in the object. Each one decodes in #115 to the
  destination listed in records.json: 12 direct calls, 12 GOT operands (RELATIVE values or the
  `memcpy`/`memset`/`memcmp` GLOB_DAT imports) and 11 PC-relative data references. For the
  eight .rodata references the verifier compares the probe's referenced bytes with #115's. For
  the two Location references it compares path suffix, line and column on both sides. For the
  Bytes vtable it checks five RELATIVE slots in #115 (the first is 0x5bce790) against five
  absolute relocations in the probe, the first to `static_clone`.
- Unwind record: the CIE matches apart from its PC32 personality field. The CFI program and
  all 100 LSDA bytes also match.
- Helpers, checks only with no new credit (other packets register them): the probe's callees
  match 0x5bce4d0 (348 B), 0x5bce700 (116 B), 0x5bcf6e0 (235 B) and 0x5bd2f30 (849 B) outside
  relocations. The sealing helper 0x5bd43f0 is 133 bytes in the probe against 136 in #115.
- Controls:
  - With 4 codegen units the vector's element drop stays out of line, so the hardforks drop
    glue grows to 318 bytes and is called on the normal path. The body is 2,531 bytes.
  - A one-bit flip at +256, a one-byte target shift and an unmasked first relocation field
    each fail.

Layout findings from the model are inferences, not names from the binary. They include:

- Field orders that rustc 1.95 lays out at the #115 offsets: a 0x300-byte header with four
  optional words first and the extra-data Bytes at +0x40; a 0x370-byte genesis with an
  `Option<u128>` niche at +0 and a 0x258-byte configuration at +0xb0 (26 optional words, an
  optional 256-bit value, chain id at +0x208, two maps at +0x210 and +0x228).
- A four-variant condition, whose niche gives the absent case tag 6.
- The zero stores match only when the hash, address, bloom and 256-bit defaults are constant
  values (`ZERO`), not element-wise array defaults.

## Results and limitations

One window, 2,645 bytes: relocation-qualified, dependency-tagged and registered in
`research/byte-windows/evm-i11388-chainspec-builder.json`. No gate changes.

Still unknown:

- the upstream revision, names and the fork's change list (the fork has 14 fewer lines
  before this function than the proposed upstream base, per the patch analysis)
- the header maker 0x5bcd9f0 (2,769 B) and the header hash 0x1426dc0
- the exact configuration and header field names behind the matched offsets
- why the probe's sealing helper is 3 bytes short of 0x5bd43f0
- the linked layout

Next question: does the same model give the genesis header maker 0x5bcd9f0, the remaining
callee in this fork?
