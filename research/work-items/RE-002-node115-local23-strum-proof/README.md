# RE-002 #3929 — Strum ParseError across the #115 AWS and CLI callers

Base `3ec973d625a1aced38545d4d46000651ed099323`, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Packet only. The change adds a compile-only Rust root, an offline ELF verifier,
two logs, this account and their manifest.

## Candidate for integration review

Revisit `node115-alt-seq-tuples-w2-564a6f0` in
RE-001-node115-alt-serde-json-seq-tuples-w2. Its Serde Expected symbol
matches 21/25 bytes. The CLI uses this method as an unwrap error Debug
formatter. The licensed Strum Debug rebuild explains **25/25** including
the four bytes at offsets 14–17. This is a replacement comparison for one
existing window, zero new extent. The AWS copy at 0x1774e40 already has
25/25 in RE-015-i3909-cgu-reloc-placements. Neither shared records nor
gates change here.

## Observed links

The verifier checks the whole ELF, registered body hashes and the actual
signed PC-relative initial-location and range words in eight indexed FDEs.
The seed catalogue is empty. No Strum path binding surfaced in
RE-002-node115-vendor-inventory or RE-002-build-provenance. Direct searches
also miss z_vendor/strum/, z_forks/strum/ and strum-0.28.0.

* In 0x1773fd0 the GOT call at 0x1774036 resolves to 0x1775500. AL equal
  to 79 branches to 0x1774092. The 295:68 Location and the rcx table
  0x6411278 select method 0x1774e40 via R_X86_64_RELATIVE at 0x6411290.
* At 0x564cd72 (hl_node.rs 21:5) and 0x564d669 (57:5) two different
  parser failure edges share rcx table 0x64aae00. Its +24 RELATIVE at
  0x64aae18 points to 0x564a6f0. Both tables have null drop, size 0,
  alignment 1 and a single observed method pointer. All three blocks
  pass the same unwrap message and call the GOT-bound 0x1680c30
  (RE-002-node115-std-assert-link). See RE-012-node115-hl-node-args-from-clap
  and RE-012-i3927-hl-node-cli-validators-and-opts for prior caller work.
* Each formatter loads a writer and method at +24, then tail jumps with
  the 15-byte VariantNotFound argument. A second independent data reference
  selects the CLI copy. The next FDE's lea at 0x564a755 points to Gossip
  (RE-012-node115-i3927-pair-b). Immediately preceding that literal is the
  compiler-emitted string at 0x92a92d. The other occurrence immediately
  follows the AWS unwrap message at 0x481f8a. Both are already recorded
  in RE-001-node115-decoder-literal-rodata. Neither placement reads the
  formatter displacement to choose the destination.
* Compare both unchanged spans and separately evaluate R_X86_64_PC32 as
  S - 4 - (start + 14). The CLI result is -80870869. No mask beyond that
  independently checked field, no patched code. The emitted vtable's
  R_X86_64_64 at +24 resolves to the Debug section. Each target has one
  matching method addend in .rela.dyn. Swapping in the other valid method
  and flipping a literal bit are rejected independently of the file hash.

## Source and limits

The seven files in src/global-constants/vendor/strum-0.26.2 compared
byte-for-byte with the cached crates.io archive SHA-256
`5d8cec3501a5194c432b2b7976db6b7d10ec95c253208b45f83f7136aa985e29`
(VCS metadata 8b781ba159d8556090d85fe6b855fd014882e8d1). The verifier pins
the resulting sorted path/NUL/content-digest tree. Cargo.lock and the
real node-json build select this path with default and std, without derive.
aws_name.rs implements FromStr locally and reexports the error under this
feature. Its disabled-feature branch defines a local equivalent. The probe
type-checks the associated error and retains read_aws_name_fallback.
ThinLTO output connects that caller to the table and Debug method by actual
object relocations. The 37-byte failure block matches outside four relocation
fields at AWS and CLI line 57. CLI line 21 uses rsp+7 instead of rsp+15
(offset 25). The full local fallback is 283 versus 302 bytes. This build
does not qualify full callers or infer their original flags.

The shared Debug contract supports a Strum-compatible error. A generic
formatter with identical instructions remains possible. The pinned 0.28.0
control (7376771128834d28bb9beba5c39846cba62e71ec) compiled without features
also matches code, literal, table and both relocations. Its Display impl
is unconditional where 0.26.2 gates Display on std. These Debug calls
cannot select either version, std, macros, private forks or original lock.
The earlier derive-order controls in RE-015-node115-constants-cgu-order
address a different question. No Display, parser-wide, unwind equivalence
or whole-node claim.

## Replay from repository root

With the indexed checkout, rustc +1.95.0, Capstone and pyelftools as logged,
run the following. Cargo uses two jobs offline. Neither executable runs.

```sh
set -e
P=research/work-items/RE-002-node115-local23-strum-proof
python3 "$P/verify.py" >work/strum-replay.log
cmp "$P/offline.log" work/strum-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Optional published negative identification control, with the pinned archive
already staged at work/local23/strum.crate from
https://static.crates.io/crates/strum/strum-0.28.0.crate (hash in lead.log,
checked before reading members).

```sh
python3 "$P/verify.py" work/local23/strum.crate >work/strum-lead.log
grep '^0.28.0 ' work/strum-lead.log | cmp - "$P/lead.log"
grep -v '^0.28.0 ' work/strum-lead.log | cmp - "$P/offline.log"
```

Preflight make doctor passed. The first make verify timed out during
verify_packets. A longer make verify passed before packet creation
(17404 manifests, 138007 entries, 11 grandfathered rows). Packet replay,
manifest and staged whitespace checks cover this isolated change.
