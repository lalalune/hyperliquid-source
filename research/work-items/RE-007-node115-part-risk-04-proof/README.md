# RE-007 #3916 · part-risk-04 · independent placement of the #115 notional ratio

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial test base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Boat initially could not fast-forward
(missing history object 4a0ae78878776c0e0cba2945bd3fdebedb1eb787). Both input Rust trees
had zero diff against origin/main `668936e31c520e6c4940a0b963c5bbdc6ecee29a`
and that revision still reports 496/548. Boat subsequently synced to this revision for final replay.
An intermediate make verify timed out during verify_packets.py before sync. Static offline work only.

## Question and change

Can the separate inline loop in the collector predict every previously masked field of
`node115-risk-ntl-share-44dcf80`? This packet adds the independent ELF verifier,
its output, filtered release test results and manifest. Coordinator candidate for a
placement upgrade of that existing row only. No new extent, gate or registry edit.

The assigned src/node115-clearinghouse-ntl-ratio has one no_std lib.rs, no dependencies,
and models the arithmetic, error distinctions and result words. Its test suite exercises
rounding, saturation and indexing. RE-007-node115-notional-collector already connects it
to the two-span caller. For compiler output we rebuild the separately registered
src/node115-risk-ntl-share workspace from RE-007-node115-risk-ntl-share. Its recon binary
depends on ntl_share_l1 (share, checked product and Ntl subtraction), which depends on
ntl_share_qtys (finite clamp). ThinLTO inlines the clamp. These are independent models.
The compiled body below belongs to the latter workspace alone.

## Observations and inference

The verifier reads PC-relative signed FDE starts and lengths from .eh_frame using the
CIE encodings at the indexed coordinates. Capstone consumes both full extents and
checks local jump destinations against instruction starts. The 1,299-byte collector
at 0x3db8470 calls share at 0x3db8525. Its later inline loop supplies a disjoint
set of references. Before comparing share text, the verifier builds these bindings.

* Six PC32 constant uses map by full ELF constant entry contents to five distinct
  caller-referenced addresses. The caller loads the low clamp twice, so simple
  ordinal pairing would be wrong.
* Four PC32 Location uses map via the compiled file relocation, source expression
  and line to the corresponding role in the caller. The assumed correspondence is
  indexing to oracle.rs:433:18, unwrap to clearinghouse.rs:179:98 and overflow
  reporting to impl_ntl.rs:70:1. The verifier decodes the target paths through
  R_X86_64_RELATIVE. Source locations themselves differ between builds.
* Four GOTPCREL uses map by Rust symbol role to the indirect calls immediately
  following those caller Location loads. Their dynamic relocations select the
  three independently checked FDE starts. See RE-002-node115-std-assert-link
  for bounds, RE-002-node115-sysroot-call-link for unwrap and
  RE-001-node115-overflow-event-identity for the partially matched overflow sink.
  The reconstructed quantity_alert is a stand-in.

For each ELF relocation we compare the little-endian signed prediction
`symbol_or_slot + addend - (share_start + field_offset)` directly to the held-out
four bytes. Neither machine code input is patched. offline.log includes the full
unplaced object text, actual relocation kinds, role labels, addends, predictions,
peer disassembly and observed field instructions. Raw equality is 496/548.
All 492 bytes outside the fields and 56/56 predicted bytes agree, explaining all
52 differences across 138 instructions. This conditional placement result covers
0x44dcf80..0x44dd1a4 only. It does not establish the caller's compiler identity,
helper implementations, panic metadata identity, unwind equivalence, runtime
floating-point mode or a complete link.

## Replay from repository root

Use Linux AMD64, rustc 1.95.0, Python 3, Capstone 5.0.7 and pyelftools 0.32.
The verifier uses a temporary Cargo target under work/ and runs the locked offline
release build with two jobs, save-temps and v0 symbol mangling. It rejects one-bit
corruptions of each observed displacement and the entry opcode after digest
validation. Swapping the peer panic slots changes exactly +0x19f and +0x220
and fails comparison independently of target corruption.

```sh
set -e
mkdir -p work
make doctor >work/d 2>&1
make verify >work/v 2>&1
p=research/work-items/RE-007-node115-part-risk-04-proof
for crate in node115-clearinghouse-ntl-ratio node115-risk-ntl-share; do
  CARGO_TARGET_DIR=$PWD/work/r04-tests cargo +1.95.0 test -j2 --offline --locked --release -q --manifest-path src/$crate/Cargo.toml >work/$crate.test
done
for crate in node115-clearinghouse-ntl-ratio node115-risk-ntl-share; do
  echo "$crate"
  grep 'test result: ok. [1-9]' work/$crate.test
done >work/r04-rust.log
diff -u "$p/rust.log" work/r04-rust.log
python3 "$p/verify.py" >work/r04-replay.log
diff -u "$p/offline.log" work/r04-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Final replay on 668936e31c520e6c4940a0b963c5bbdc6ecee29a passed doctor, both
release suites (10 + 7 tests), both log diffs and the local manifest. make verify
passed on the initial base but failed after sync in verify_packets.py on
../../../tools/node115_lu_bintableinit_caller_6sites.py. The unrelated tool matches
HEAD (SHA-256 b2a273547e6a1739ebb1b4c769e2949aa52645d870e5741fbba64841d4e11c92).
No change to that tool or its packet.
