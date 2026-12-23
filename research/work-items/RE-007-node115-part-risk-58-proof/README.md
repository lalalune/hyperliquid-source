# RE-007 #3916 · Which samples reach the risk average batch?

Linux x86-64 node #115, ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `f9da05f51bbdb6ffc24375b003743eac78660f8a`. Static offline only.
Changes are this packet and the projection library in
`src/node115-risk-average-samples/bin/src/lib.rs`. No new registered window or gate.

## Observations and mapping

The current catalogue already credits batch 0x447f950 and its entry,
or_default and update callees (0x3cd4600, 0x3f15ab0, 0x4525f90).
Their respective raw differences are 23/360, 18/995, 7/337 and 56/497.
The seed file has no inferred addresses. The index supplied leads.
verify.py checks actual PC-relative FDE fields and LSDA pointers in the
ELF for the five functions under study. Linear decoding reaches each FDE end
and all 537 local direct jumps land on instruction boundaries. This does
not establish reachability or resolve indirect jumps. offline.log records selected
instructions and relocation evidence. The following is a success-path
slice of caller 0x54d57b0, outside the existing batch comparison.

* 0x54d6a48 reads a count, scales by 16 and branches around allocation
  and iteration when zero (pointer 8). The populated loop reads a word
  at +0x110 and calls through r13 loaded from 0x64e4e78, RELATIVE to
  0x38d26a0. It stores that word and rax in successive pairs, advancing
  source by 288 and destination by 16. Count, pointer, count at rsp+0x570
  become the third argument after intervening calls including 0x38b7320.
  At 0x54d6bf9 r13 now supplies the owner. This and two peer calls
  (0x2bf42d6 and 0x54d0f22) select slot 0x64e79e0 -> 0x447f950.
  Only the first caller's producer is reconstructed.
* 0x38d26a0 passes row+0xa8 and row to 0x46df5c0, the registered
  [two-side best reader](../RE-006-best-price-22f6370/README.md).
  Two words at rsp+0x40/+0x50 are the payloads at iterator+24/+40.
  The initial search in 0x3dc44c0 skips zero, and the continuation
  appends only nonzero words. Back in 0x38d26a0 the +0x108 word is
  appended unconditionally, including zero. A full buffer can take
  the grow call at 0x38d2710. The new length reaches 0x452aec0.
* Only lengths 1 through 3 are reachable here. The singleton bypasses
  sorting. Unsigned insertion ordering and the parity test select the
  middle or the floor mean of two, using AND plus shifted XOR.
  See also [median comparison](../RE-007-i3916-risk-median-rebuild/README.md).
  A nonzero result replaces the saved +0x108 word at 0x38d2754.
  With this input domain a zero median implies a zero fallback, so
  tests cannot distinguish removal of that conditional. The instruction
  check preserves the distinction. For example one book price 9 and
  fallback zero give 4, while two prices 8 and 5 with zero give 5.

Names asset, price, fallback and owner are inferred. The independent
Rust projection supplies the Vec consumed by Prices::add_samples, taking
the book reader as a callback. It models the two payloads and successful
selection with fixed scratch storage. It does not emulate temporary heap
allocation, failures, book internals, intervening state changes, the
owner bounds failure or the full caller. The 36-word row models stride
only. No runtime type or price scale is established. The old map and
update stand-ins remain. No byte identity claimed for the new projection.

## Cleanup and compiler comparison

The caller's call-site table selects 0x54dae6c for 0x38b7320. A nonzero
count takes the buffer release via 0x54dafdd. The subsequent batch call
selects 0x54dab1c and jumps past that release to 0x54dafea. This supports
ownership transfer. The batch's landing pad tests capacity and frees
capacity times 16 via 0x64df4a0 before resuming unwind.

The [prior batch](../RE-007-node115-risk-average-samples/README.md)
left the LSDA untested. The edited workspace still produces its same
360-byte post-ThinLTO text. Six ELF fields (four PLT32 and two GOTPCREL,
24 bytes total) account for all 23 raw differences. No operands rewritten.
The two PC32 FDE relocations identify this function and its exception table.
**Negative result** — 5/16 LSDA section bytes differ including alignment
in the denominator. Target [0xd0,0x113) covers entry, or_default and
update. Built [0xe3,0xeb) covers only or_default. Both land at +0x141.
The narrower range is consistent with the two other stand-ins having
no unwinding operations. No unwind equivalence or new placement credit.
The corruption control changes the real target table's landing offset
to +0x140 in memory and requires semantic rejection before any byte
comparison of the corrupt input.

## Replay from repository root

Use Linux AMD64, rustc 1.95.0, Python with Capstone 5.0.7 and pyelftools
0.32. Use an initially unused work/build58 for saved objects. Workspace
Cargo.lock and vendored tikv-jemallocator 0.6.0 are unchanged. The verifier
uses two jobs, offline locked release ThinLTO, overflow checks, 256 l1
codegen units, save-temps and v0 symbols. It checks the prior committed
body against a rebuild. Compiler symbol hashes may vary with checkout.

```sh
p=research/work-items/RE-007-node115-part-risk-58-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/replay58.log
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/build58"
export RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0'
cargo +1.95.0 test --release --locked --offline --manifest-path src/node115-risk-average-samples/Cargo.toml -p hl_avs_bin --lib -- --test-threads=1
mkdir -p work/tmp58dir
case=tests.test_risk_average_samples_115.AverageSamples115Test
TMPDIR="$PWD/work/tmp58dir" python3 -m unittest "$case.test_rebuild_is_identical" "$case.test_manifest_matches_files" "$case.test_committed_body_compares_with_target" "$case.test_records_bind_target_and_window"
```

The Rust controls cover empty input, repeated keys, order, zero fallback
and 216 triples checked independently with u128 arithmetic and clamping.

The handoff test passes the projected Vec to the real workspace batch
with excluded and included assets. It observes the existing stand-in's
first insertion only. The projection is the hl_avs_bin package library,
tested directly by Cargo. The anchor binary stays unchanged. An initial
l1 export passed reconstruction but broke the prior packet's pinned
source digest, so that edit was withdrawn and the manifest retested.
Only add_samples is compared as compiler output. Its hex and actual
ELF relocations are in offline.log. tests.log covers the new Rust.

Clean independent rebuild and make doctor passed on 572e03b117fd1e41787b7f2e5fb08e672868310d
before Boat refreshed main. make verify failed on the unrelated
src/node115-agent-erase-state/nonce.rs packet digest. An earlier run
on f7af0efa5b stopped at tools/node115_lu_bintableinit_caller_6sites.py.
On the submission base make doctor passed, make verify repeated the nonce.rs
failure and all four focused Python checks including the independent rebuild
passed. The packet verifier and four Rust tests also passed.
Full suite and integration remain with the reviewer.
