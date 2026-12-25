# RE-004 #3908 · part-assets-03 · signed-bound caller placement

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested parent d032b0fd2b33daa7382533c73e57dfc624779fd9. Offline, non-UI.
Only this packet changes. The verifier, raw rebuild and test logs, this
explanation and a relative checksum list supplement the existing risk row
`node115-risk-side-margin-swap-4483920`. Coordinator candidate for placement
evidence on that row only. Zero new window bytes or gates.

## Question and result

Can the 12 fields excluded by RE-007-i3916-risk-side-margin-swap be
predicted from other functions and data? The fresh object agrees at 608
of 650 bytes before placement. Six of 48 unresolved field bytes happen
to agree. All 602 remaining bytes match directly. The 42 differing
offsets reproduce the catalogue exactly. Independent field calculations
predict all 48 bytes, accounting for 650/650 under the stated placement.
No masks in the final comparison, no machine code writes or captured
execution. The catalogue supplies row boundaries and integrity checks,
never relocation values. The verifier derives the predictions before
decoding the held-out function.

## Observations and inference

* Actual .eh_frame record 0xebc980 spans [0x4483920,0x4483baa).
  Capstone decodes 184 instructions. Structural traversal reaches all
  starts following conditional edges and assuming calls can return.
  This includes the synthetic-row frontier from RE-004-signed-bound-kernel-115.
  The product guard branches to 0x4483b14 before the sign test at
  0x4483ad7. The js at 0x4483ada reaches the size location at 0x4483b65.
  EDI is cleared before the indirect call at 0x4483b73. If it returns,
  RCX becomes -1 before rejoining at 0x4483ae3.
* PLT32 uses the ordered get, hash and get_index_of calls in the
  registered side-pair peer 0x4483860. The correspondence follows the
  shared user then asset lookup in the two Rust reconstructions. Each
  destination is checked against its own registered FDE and body digest.
  GOTPCREL uses unique .got R_X86_64_RELATIVE entries for the registered
  predicate, quantity report and bounds panic. Calls in open-order cap
  0x2a82220, leverage update 0x44831a0 and side pair confirm those slots.
  Assigning symbol roles across builds is an inference.
* PC32 follows each object location's R_X86_64_64 string relocation,
  including the addend into pooled strings. Cargo remaps the vendored
  IndexMap prefix to the recorded upstream path. Exact path, length,
  line and column yield 3 notional, 9 size and 5 map candidates in
  .data.rel.ro. Intersecting with RIP-relative LEAs in the three
  disjoint peers leaves one address each. Data equality alone failed
  uniqueness. offline.log includes the compiled section hex, relocations,
  data and peer xrefs. Each signed field is checked separately as
  destination plus ELF addend minus field VA, using the slot for GOT.
* Corrupting one bit of the first object RELA addend leaves text unchanged
  and fails only field +0x23. Corrupting the pooled impl_sz path leaves
  zero eligible locations. Both controls use in-memory object copies.

## Scope

The assigned no_std lib.rs has no dependencies. input_only_driver.rs
adapts six input words via std. The library's frozen tests and
tests/adversarial.rs exercise both observation frontiers, zero divisors,
signed zero, the product ceiling and MIN. The enclosing Rust reconstruction
in src/node115-risk-side-margin-swap independently expresses the arithmetic
in Pos::margin. It uses side_margin_sink and vendored IndexMap 2.10.0,
hashbrown 0.15.4 and equivalent 1.0.2. Its NonZeroU64 price excludes the
synthetic zero multiplier needed for MIN to pass the product guard.
No claim of native reachability, economic meaning or ABI for Row.

This is conditional caller placement at the known FDE base. The get
section is 794 bytes versus 205 in the target. Hash and get_index_of
sizes agree (371 and 244), which does not establish helper identity.
No helper rebuild equivalence, unwind byte identity, independent linker
layout, full integration or whole-node result is claimed.

## Replay from repository root

```sh
p=research/work-items/RE-004-node115-part-assets-03-proof
python3 "$p/verify.py" > work/03repeat
cmp work/03repeat "$p/offline.log"
rustc +1.95.0 -vV
cargo +1.95.0 test --manifest-path src/node115-signed-bound-kernel/Cargo.toml --offline --locked --release -j2 --target-dir work/03kernel --quiet -- --test-threads=1 --format=pretty
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier runs cargo +1.95.0 rustc offline with two jobs in a fresh
work directory. Two rebuild logs agreed. make doctor passed. make verify
failed on the parent with a packet digest mismatch for
src/node115-agent-erase-state/nonce.rs. Earlier checkout f7af0efa5b
stopped on ../../../tools/node115_lu_bintableinit_caller_6sites.py.
Neither file is part of this change. Integration suite deferred to reviewer.

## Rechecking the compact catalogue

The compact coverage file omits `raw_difference_offsets`. The original
vector is from `research/catalogue/byte-coverage.json` at the tested base
above, Git blob `c8d970e09dd5133699682ae14392381e20052090`.
The verifier checks the current raw equality count and also checks the
catalogue vector whenever the field is present.

The verifier compares the fresh 650-byte swapped_margin section to the
pinned target and checks its SHA-256 against the registered Rust section in
`RE-007-i3916-risk-side-margin-swap/bodies.bin`. It checks every one of the
42 original unequal offsets before comparing the twelve predicted operands.
The comparison still requires 608 raw equal bytes.

## Integrated replay

On Linux amd64 with Rust 1.95.0, Python 3.12.16, Capstone 5.0.7 and
pyelftools 0.32 the verifier reproduced `offline.log` byte for byte.
The two negative controls passed. The four release tests passed with
the original `RE-004-signed-bound-kernel-115/target-smoke.tsv`. Only the
timings and a trailing blank line differed from `tests.log`.

For an exact log comparison, use the original build root
`/var/tmp/hl115/part-assets-03/tree` in an isolated Linux workspace.
The absolute path enters the IndexMap remap flag. A replay in
`/tmp/tree` passed the checks but changed three mangled IndexMap suffixes
and the anonymous data symbol digest at four references. The original
log is retained and no symbol or byte differences were masked.
The original verifier raised `KeyError: 'raw_difference_offsets'` on the
same compact catalogue.
