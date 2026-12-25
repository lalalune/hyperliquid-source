# RE-002 #3929 · pin-project-lite and retry receiver replacement on #115

Linux x86-64 node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `3ec973d625a1aced38545d4d46000651ed099323`. Only this packet
changes. It contains the verifier, its stdout, this analysis and their manifest.
Static only. No execution of the node or harness.

## Finding

Two registered, source-identical Map polls can be distinguished by the
cancellation branch. Both drop their pinned retry receiver via the same
guard. Both install Complete even when dropping that receiver unwinds.

| Map FDE | guard call | cancellation Location | fork conn.rs | inferred public counterpart |
|---|---|---|---|---|
| 0x15cf500 | 0x15cf573 | 0x64017a8 | 395:35 | Http2SendRequest::send_request_retryable |
| 0x15cff30 | 0x15cffa3 | 0x6401778 | 327:35 | SendRequest::send_request_retryable |

The mapping uses the +220 PC-relative field, the Location's RELATIVE
relocation to `z_forks/hyper-fork/src/client/conn.rs`, the literal
`dispatch dropped without returning error` and both matching closures in
the checksum-pinned public Hyper 0.14.16 source. Both public closures take
the receiver from dispatch.try_send and call rx.then. Futures-util 0.3.31
implements Then with Flatten over Map. The two other Location references
in each body lead to the actual Map source at 62:17 and 58:49. The branch
and payload evidence below supports this interpretation independently of
the fork filename. This does not establish the entire fork's revision.

## Control flow and exception evidence

Offsets below are relative to each Map start. The poll at +0x2a calls
0x1606fd0 (registered Tokio oneshot Receiver poll) with self+8. Tag 6
returns pending without replacement. The ready branch copies 0x118 bytes.
It saves the pointer to the pinned field on the stack and passes its
address to 0x15b4fc0 at +0x73. Normal return stores 1 to the Map state
at +0x78. Tag 5 then leads to the cancellation branch.

Both actual FDEs select an LSDA entry [0x6b,0x78) with cleanup +0x10d.
It saves the exception and writes the same state at +0x110, checks tag 5,
conditionally drops the temporary through 0x15dc210 and resumes unwinding.
The unreachable arm has a separate cleanup at +0x128 after an earlier
state store. This is evidence for the reverse guard order in the enum
project_replace expansion (local src/lib.rs lines 1194–1224, 1483,
1814–1845). UnsafeDropInPlaceGuard drops the pinned field first.
UnsafeOverwriteGuard writes the replacement even on the cleanup edge.
The code does not demonstrate an actual runtime exception.

The guard's new ET_REL section names a Result drop containing Hyper
Response<Body> and an error pair including Option<Request<Body>>. The
target calls the independently registered Result drop at 0x15f1950.
The guard's normal tail and exception cleanup share one Arc::drop_slow
slot resolving to 0x2e8a6a0. The entire 44-byte exception table matches
the local object including padding. Its two indirect waker calls and
payload drop have the same +204 cleanup. Dynamic waker implementations
and the exact generic type of the callers' separate cleanup at 0x15dc210
remain unresolved. Decoded destinations are observations, not independent
link placements. No operands were inserted into compiled code.

## Provenance and accounting

The vendor inventory and build provenance identify hyper-fork but give
no direct pin-project-lite pin. The local net-utils peer-stream Cargo
tree uses futures-util and Tokio through the 0.2.19 path patch. Its
tcp/peer.rs uses unfold, whose UnfoldState also uses project_replace.
That local use does not attribute the Hyper callers to tcp/peer.rs.
The verifier compares the macro library file and Map file with checked
public archives. The local macro crate declares no Cargo features.
The guard compiles from the existing Wave 6 harness (Tokio 1.53.1 full,
Hyper 0.14.29 full, futures-util 0.3.31, ThinLTO, opt 3, overflow checks)
with only the 0.2.18 package replaced by the assigned 0.2.19 path.
This is a comparison graph. Its Hyper version differs from the public
coordinate match. The two caller objects come from Wave 4, not this build.

* 0x15b4fc0 has 244 bytes. The new unlinked section equals the archived
  Wave 6 0.2.18 section including all six relocation positions, types and
  addends. 23 raw differences with #115 lie in 24 field bytes. All 220
  other bytes agree. This window cannot distinguish those patch versions.
  Neither 0.2.16 nor 0.2.17 is excluded. The separate 0x16cb530
  instantiation is outside this result.
* Each 328-byte Wave 4 body differs at 63 bytes in 17 fields. The prior
  thinlto-external-slots-link packet places seven fields per caller,
  leaving 35 raw differences in ten fields each. The verifier checks
  both archived forms and the target by SHA-256 and recomputes offsets.
  The remaining fields address Receiver poll, the guard, three literal
  and Location pairs, and two temporary drops. The two callers have
  identical decoded destinations except the fork Location.
* Coordinator candidates are the two caller annotations and guard
  exception-table comparison above. All three FDEs (900 bytes) already
  have owners. No new code coverage, private source identity, full
  feature set, independent complete relink or gate is claimed.

## Offline replay from the repository root

Requires the Boat FDE index, Python 3.11+, Capstone 5.0.7, pyelftools
0.32, rustc +1.95.0 (59807616e, LLVM 22.1.2), cached Wave 6 dependencies
and public pin-project-lite 0.2.19 and Hyper 0.14.16 archives. Cargo
diagnostics go to stderr. Scratch copy and build cache use work/l23/h.
The script runs cargo +1.95.0 tree --offline --locked for peer-stream,
updates only pin-project-lite in the scratch lock and runs
`cargo +1.95.0 rustc -j2 --release --offline --locked --config <path-patch> -- -Csave-temps`.
The two controls per caller swap the resolved fork Location and flip
one LSDA byte to redirect cleanup from +0x10d to +0x10c. Both checks
run on decoded inputs independently of the whole-file digest.

```sh
set -e
P=research/work-items/RE-002-node115-local23-pin-project-lite-proof
python3 "$P/verify.py" >work/local23-pin-replay.log
cmp "$P/offline.log" work/local23-pin-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Base checks were `make doctor` and `make verify`. After an initial
timeout during packet verification the retry passed (17,404 manifests,
138,007 entries). Packet checks above and `git diff --cached --check`
are the change-specific checks. Full integration testing is deferred.
