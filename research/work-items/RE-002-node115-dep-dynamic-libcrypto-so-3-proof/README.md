# RE-002 #3929 · libcrypto.so.3 in #115 pending TLS cleanup

Linux x86-64 hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `f9da05f51bbdb6ffc24375b003743eac78660f8a`.

The coordinator can attach this placement proof to existing
`node115-i3922-tlssweep-29f4b00` and its incoming edge from
`node115-i3929-hse2-29e9fb0`. No new window or gate credit.
The earlier rust-core-crate-drops exploration reported a longer build.
The later TLS harness sweep already found the 252-byte section in CGU 7
of its 11-unit build, but recorded both sdallocx references as
`callee-not-in-build`. This replay checks both through an independent
linked jemalloc build and tests the complete set of displacement equations.

## Observations

* Two calls at 0x294fa42 and 0x294fc72 select the same FDE start,
  0x29f4b00. This predicts the state-4 call at 0x29e9fd8. Its PLT32
  field accounts for two of the 100 unequal bytes in the 511-byte
  parent. The other 98 unequal bytes remain outside this proof.
* The parent checks byte +0x68 and passes +0x70 on state 4.
  In the child, first word 2^63+2 bypasses cleanup. Otherwise it calls
  SSL_free then BIO_meth_free with pointers from parent +0x90 and +0x98.
  Word 2^63+1 returns after both calls. NEG overflow for 2^63 selects
  the tail to 0x29eca70 with child +8. The remaining path walks
  72-byte entries, clears the first byte of one string and optionally
  another, skips the third free for signed size <= 0, then releases
  nonzero backing capacity at 72 bytes per entry. These are static
  branches over the observed representation. No invalid states exercised.
* The unrelated 0x2a01b00 FDE calls the same error destructor twice
  and uses GOT 0x64df4a0 on call and tail edges. Its RELATIVE addend
  resolves to 0x635de30. All four RIP-relative allocator edges in
  the error destructor agree. The Wave 20 and jemalloc source-link
  packets independently supply 209/209 and 165/165 matching bytes.
  The entry loop caches this slot in r13 and the vector tail uses
  it directly. SSL and BIO slots come from versioned GLOB_DAT records.
* For each original compiler relocation, compare the signed little-endian
  word with destination + addend - field VA. Kind 9 uses GOT slot VA,
  kind 4 uses the local destination. The log preserves unlinked hex,
  fields and raw comparison. All 20 different bytes are accounted for
  by five four-byte fields. Raw equality stays 232/252. No masking,
  synthetic linked body or target instruction reuse in the reconstruction.

## Attribution and limits

The drop types and field roles are inferences from the compiler symbols,
control flow and separate build evidence. Wave 20 permits layout aliases.
The comparison lock pins openssl 0.10.73, openssl-sys 0.9.118,
native-tls 0.2.14 and tokio-native-tls 0.3.1. This reuses the existing
Rust 1.95.0 release ThinLTO section and relocation records offline.
No fresh build is claimed. An exploratory standalone Rust drop model
gave 246 bytes and was excluded from the comparison.

The provenance packet's NEEDED list and OpenSSL version requirement agree
with the ELF. All 28 libcrypto GLOB_DAT names in .got require OPENSSL_3.0.0.
The vendor inventory's four openssl paths and one openssl-sys path are
unversioned. No corresponding local fork is listed. Private changes,
exact node crate revisions, compiler options, runtime symbol interposition,
provider binary and private library behavior remain unknown.

## Evidence

Change types: non-ui

Test results: On Boat Linux AMD64 with Python 3.12.3, make doctor passed.
make verify passed import verification then failed in verify_packets on
an independent digest mismatch for src/node115-agent-erase-state/nonce.rs.
Only this packet changes. Replay from repository root with the following commands.

```sh
p=research/work-items/RE-002-node115-dep-dynamic-libcrypto-so-3-proof
python3 "$p/verify.py" > work/libcrypto-replay.log
cmp "$p/offline.log" work/libcrypto-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

Proof of change: verify.py checks actual .eh_frame entries, traverses
79 instructions and rejects isolated corrupted input copies at the BIO
displacement and signed loop branch after re-disassembly. The original
artifact stays read-only. The log and manifest preserve the replay.

Runtime logs: [offline.log](offline.log). Static analysis only.
