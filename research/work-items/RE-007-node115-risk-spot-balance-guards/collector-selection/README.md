# RE-007 #3916 • selecting both spot collector keys

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0322ece6468d8e050a4cdd7c50ffac8d6f66ef17. Independent MIT Rust in
src/node115-risk-spot-balance-guards (src/lib.rs, src/caller_inputs.rs,
src/selection.rs and tests/selection.rs). Existing locked dependencies.

## Evidence

Previously part-risk-24 took selected inputs. The new function resolves
both user keys and ordered token words before the call at ELF VA 0x3bf467e.
offline.log contains raw bytes and Intel decoding from the parent verifier's
digest-checked ELF, with the FDE checked against .eh_frame. Static only.

* In 0x3bf4430..0x3bf48df the first count is at self+0x140. Zero and
  singleton mismatch lead to byte 0x18. Singleton compares key at +112.
  The larger branch uses 0x47172c0 and 0x3ed2b10. The join at 0x3bf44bd
  indexes by 120 and reads +48.
* The second count at +0xf8 gates two lookups, linked word then incoming
  RCX. Both compare against +152 in a singleton, so equal keys may reuse
  one record. Either miss yields 4. Larger maps call 0x3ed2280 twice on
  success. Both indices scale by 160. Words at +24 are saved in order
  at rsp+128 and rsp+120. BSWAP and tag 0x32 construct two adjacent
  20-byte users. The second native word and user go to 0x3bf4950.
* Inference assumes well-formed unique-key maps. Rust scans bucket slices.
  No claim for hash implementation, corrupt indices, allocator, iterator,
  unwinding or the meaning of the tags. No compiled comparison, masks,
  registry entry or gate change. Next trace the collector's ring rows.

## Reproduce

From repository root with Python 3, Capstone 5.0.7 and rustc 1.95.0
(59807616e 2026-04-14), run

    d=research/work-items/RE-007-node115-risk-spot-balance-guards/collector-selection
    python3 "$d/replay.py" | diff -u "$d/offline.log" -
    cargo test --offline --locked --manifest-path src/node115-risk-spot-balance-guards/Cargo.toml --release

The Rust probe uses decoded field slots, tags and errors and a separate
index formula over 4 lengths and 4 key choices per map. All 256 cases
passed. A +32 substitution for +24 failed as expected. This tests the
static interpretation and does not execute the target. Eight Rust tests
passed, including the new singleton, miss and reverse-order cases.
