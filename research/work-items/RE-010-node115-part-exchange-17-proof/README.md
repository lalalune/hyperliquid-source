# RE-010 #3919 · UserOutcome quote agreement

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested tree based on `03277004f0a6849323ff9bb44abe6c78e3a66f72`.
Reconstructed MIT Rust in `src/node115-risk-question-outcome/src/bin/quote_agreement.rs`
has SHA-256 `fbd0ec79050fac93671f0638489d8e963d31ce9d1ae442f8260c8b0c5cd1ebe4`.

## Observations

The previous owned-value propagation builds to 83 bytes with two separate
byte loads (base.log). The earlier RE-007-node115-risk-question-outcome
sweep also found 86-byte variants with inverted tag comparisons.
Selecting the first borrowed error with a lazy fallback, then copying its
code, produces the shared load at 0x3c049c9 and both comparisons against 1.
The remaining question marks safely extract the successes.

The node FDE at 0xe501e4 covers [0x3c049a0,0x3c049f6). All 28 instructions
are reachable by following both conditional successors and returning from
the one call. The Rust object agrees on 84/86 raw bytes and 82/82 outside
the single four-byte R_X86_64_PLT32 at +0xc. The object targets side_slots
with addend -4. The linked call at 0x3c049ab resolves to 0x46dfab0.
Changing the mismatch immediate at +0x53 or the displacement at +0xc
in separate copies fails the corresponding check. The first verifier draft
included expected relocation differences in its mutation diagnostic. The
final verifier reports only unmasked offsets there.

Tag 1 at stack +0 or +16 selects byte +1 or +17 in that order.
Otherwise a 64-bit comparison of +8 and +24 yields success with the word
or error 15. The callee tests each list length against one and stores zero
at both error payload offsets (0x46dfb3e and 0x46dfb49). Its first length
failure still reaches the second lookup at
0x46dfafd, including the bounds branch at 0x46dfb26.
Both failures therefore have the same observable code. Their priority
is visible in the branches only.

GOT 0x64e69e8 points here via RELATIVE. Three UserOutcome calls at
0x283b766, 0x567c9e6 and 0x567d3d6 map tag 1 to 0x193 reason 8,
discarding the inner distinction. See offline.log and
[the admission study](../RE-010-node115-user-outcome/README.md).

## Interpretation and scope

Quote agreement in the split path is inferred from the callers. The names,
partial layouts and original source shape remain inferred. This is one
exchange candidate with no overlapping catalogue window at review time.
No registry or gate edits. The separate question_outcome path calls
side_slots directly. Its 466-byte prior comparison still rebuilds.
The 214-byte side_slots FDE agrees on 190/190 bytes outside six 4-byte
PC32/GOTPCREL fields listed in offline.log. Panic targets and location data
remain unresolved here. Neither existing window receives new credit.
No unwind equivalence, runtime, whole-node or full handler claim.

The original binary uses the locked vendored indexmap 2.10.0, hashbrown
0.15.4 and equivalent 1.0.2 for Book lookups. The quote check itself uses
only the row and context. Other entry/raw lookup functions retain compiler
specializations. The new binary imports that module directly.

The old packet pins every original crate file. An in-place edit failed
make verify and was reverted. Select --bin quote_agreement for the new
probe or --bin risk_question_outcome for the original. The new probe
retains both function pointers as in the original harness. Retaining only
same_slot failed the callee relocation check. Base.log was captured on
60903ab09f9b391b119211d42f43c56793bb2669 with identical pinned sources.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64, rustc 1.95.0, five release tests passed,
  including high-bit inequality, list lengths 0/1/2 and second-side bounds.
- Proof of change: base.log and offline.log compare the old and new builds
  to the complete target FDE. The index locates records decoded from .eh_frame.
- Runtime logs: static offline.log and local tests.log only. No capture run.

From repository root with work/index/node-115-fde.tsv present, replay with

```sh
d=research/work-items/RE-010-node115-part-exchange-17-proof
p=src/node115-risk-question-outcome
make doctor
make verify
python3 "$d/verify.py" >work/replay17.log
diff -u "$d/offline.log" work/replay17.log
cargo +1.95.0 test -j2 --offline --locked --release --manifest-path "$p/Cargo.toml" --target-dir work/17build
CARGO_BUILD_JOBS=2 python3 research/work-items/RE-007-node115-risk-question-outcome/verify.py --rebuild
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

For the baseline, in a fresh scratch directory under work, extract the
base crate with git archive and link its adjacent vendor dependency
to the same source directory. From the repository root the build was

```sh
cargo +1.95.0 rustc -q -j2 --offline --locked --release --manifest-path work/$p/Cargo.toml --target-dir work/base17 -- --emit=obj
objdump -drC -Mintel work/base17/release/deps/risk_question_outcome-*.o | sed -n '/^000.*::same_slot>:/,/^$/p'
```
