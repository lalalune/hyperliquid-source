# RE-002 #3929 · Equivalent at the #115 spot user lookup

Worker local23-equivalent, Linux x86-64. Tested base
`3ec973d625a1aced38545d4d46000651ed099323` plus this packet.
Static input `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result for integration review

Candidate to strengthen existing risk row `node115-risk-spot-try-add-hold-3bf4b00`.
The connected Rust object has 270/293 equal bytes. All 23 differences are
accounted for by seven independently predicted four-byte fields. All 28
predicted bytes match, including five already equal zeros. This is a field
comparison without writing code or making a linked executable. No new window,
registry change, milestone or additional coverage claimed.

RE-007-node115-risk-spot-hold-reserve and RE-007-node115-part-risk-28-proof
record the destinations as observations. Here the predictions precede reading
the reservation instructions. The verifier checks actual PC-relative FDE
starts and sizes at the indexed .eh_frame records, decodes peer and measured
extents with Capstone and checks direct jump boundaries. It also checks body
hashes against the catalogue and object hashes against the two RE-007 caller
records. The seed catalogue contains no address seeds.

* The separate spot FDE 0x3bfa910 calls hash, find, entry and or_default in
  order. Its four direct calls supply the destinations for connected.rs
  relocations +49, +92, +ba and +c2 (hex). Release independently shares
  these four targets. The error disposal call at 0x3bf548e supplies the
  registered drop destination for +f4. This last association depends on
  the error type inference. The local discard remains a stub.
* The unique .got RELATIVE slot for registered panic_bounds_check at
  0x1680cbf supplies +121. For +118 the compiled occupied get_mut indexes
  entries at indexmap/src/map/core/entry.rs 195:26. Two target descriptors
  match. Loads at 0x3bf3418 and 0x3bf64ce point to impl_outcome.rs 555:42
  and spot_meta.rs 590:25. Only 0x6476660 fills the single 24-byte gap
  between those spot records. The competing 0x648bdb8 gives a different
  displacement. This local grouping is an inference tested against the
  held-out caller, with no assumption of a global linker ordering rule.
* For each ET_REL field compare S+A-P (GOT slot for type 9) to the original
  four bytes. No target operand enters that calculation. Types 4 and 2
  are PLT32 and PC32. All addends are -4. The control flips the column
  in a copy of the actual ET_REL data from 26 to 27 and requires rejection.

## Source discrimination

RE-002-node115-vendor-inventory and RE-002-build-provenance have an
unversioned indexmap directory. The ELF lacks the literal `equivalent-`.
Assets has the same 1.0.3 lib.rs as reserve but no equivalent in Cargo.lock.
The two spot graphs use local Cargo patches. Locked metadata gives indexmap
default and std, with empty feature sets for hashbrown and equivalent.
The two equivalent lib.rs files differ only in /// documentation lines.
The blanket Eq/Borrow implementation calls PartialEq::eq. Local hashes
identify these licensed inputs, without authentication against upstream
archives or exclusion of a private target fork. The 1.0.1 lead remains unbound.

Both spot callers use user_states.entry with a 20-byte key. IndexMap
map/core/entry.rs:12 constructs the closure calling Q::equivalent at
map/core.rs:59. At 0x3ee6a3e the unsigned bounds failure leads to that
59:35 descriptor. Success scales by 112 and compares 16+4 bytes at +88
and +104. A non-full equality mask retries at 0x3ee6a10, equality exits
to 0x3ee6aac. This constrains the inlined comparison independently of
the crate name.

Both objects yield the same 300-byte find section, 268 raw equal bytes
and eight relocation fields. RE-002-node115-hashbrown-raw-link already
covers the placed helper. The new comparison follows both real caller
relocations and the nested source Location relocations. Reserve
(2.7.1 / 0.15.2 / 1.0.3) agrees at all four coordinates after removing
build prefixes and the local indexmap version. Release (2.10.0 / 0.15.4 /
1.0.2) agrees only at the equivalent closure. Its hashbrown lines
91, 1919 and 90 disagree with 89, 1886 and 88 even ignoring directory
versions. Thus the release graph reproduces the instructions while failing
the source data test. Neither graph uniquely identifies equivalent.

Release 0x3c0daf0 remains 286/317 raw with nine fields. Both local hash
helpers are 403 bytes versus 363 in #115. Helper bodies, private types,
unwind identity and transitive linkage remain outside the placement result.

## Replay from repository root

Only verify.py, its deterministic offline.log, this README and the manifest
are added. Python 3.11+, pyelftools, Capstone and rustc +1.95.0 are required.
The verifier builds offline with two Cargo jobs, uses the existing connected
reserve recipe and release bin, and prints object hex, RELA, differences
and controls. No captured program runs. make doctor and make verify passed
on the base after retrying a timed-out verification. Integration owns the
full suite.

```sh
P=research/work-items/RE-002-node115-local23-equivalent-proof
python3 "$P/verify.py" > work/local23-replay.log
cmp "$P/offline.log" work/local23-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
