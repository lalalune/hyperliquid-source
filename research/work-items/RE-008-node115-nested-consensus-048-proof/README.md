# RE-008 #3926 — Compact publication and the two unwind responsibilities

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `91fcc29cc492e69603a187bfca572386dc39fd7f`. Static analysis only.

## Question and scope

Which cleanup owns the five-byte vector when the execution-state store is
called, and what remains live in its caller? The existing
RE-008-node115-execution-projection packet maps the loops and descriptor.
RE-008-node115-execution-publication describes normal replacement.
RE-001-i3906-arc-stores already registers the 221-byte store. This packet adds
the cross-frame exception-table binding and compiler unwind comparison only.
The selector has no byte window at its start. Its two listed ordering helpers
0x23316c0 and 0x2e35350 already have windows and precede the projection.

The parent Rust library reexports the child and exercises it in a test.
The child implements row copying. The build script imports its actual
PACKED_ROW_BYTES into a separate Vec payload and rebuilds the existing MIT
arc-stores probe with rustc 1.95.0 ThinLTO. The probe models storage layout
and substitutes a black-box scope. This does not establish production Rust
wiring, native names or an implementation of the lock.

## Observed bindings

verify.py reads both actual .eh_frame entries, checks their indexed bounds,
CIE encodings and PC-relative LSDA pointers, disassembles both whole extents
and checks direct local branch boundaries. It decodes ULEB call-site rows
using the last byte of each call. offline.log preserves the tables, calls,
compiler bytes, relocations, raw differences and resolved slots.

* In 0x2af7150 the ordinary count forms a fivefold allocation request.
  The scalar path copies 4+1 bytes at row offset 69 and advances by 80.
  Stack +0x138 holds count, pointer, count and the context word. Call
  0x2af76af passes this descriptor to 0x2502370.
* The store retains descriptor words zero and one in r13 and r14. Its
  48-byte allocation null branch reaches the alignment-8 error dispatch
  at 0x250241f. Only [0x2502415,0x2502425) has a cleanup pad in this
  store. At 0x2502427 zero capacity skips release. Otherwise the call
  at 0x250243f passes (r14, 4*r13+r13, 0) to 0x635de30. Both branches
  resume via the imported _Unwind_Resume. Neither the allocation call
  itself nor the scope call has that local pad.
* Caller LSDA 0x25fd2c sends [0x2af76a0,0x2af76b4) and the earlier
  vector allocation error dispatch at 0x2af77b2 to 0x2af77cc. This jumps
  to 0x2af77d0, passes **rsp+0x158** to 0x2abc3f0 and resumes. That is
  the producer destination and source of the later 176-byte copy.
  The separate send at 0x2af76e6 has no caller pad. The cleanup helper
  call itself has action 1 with landing target 0x2af77e8.

Thus the conditional store cleanup releases the compact backing allocation
by capacity. The caller cleans up the separate producer result. No actual
allocation failure, unwinding at runtime, rollback, or full helper behavior
is claimed. Helper labels follow the registered jemalloc source link,
reserve-growth, std-vtable-link, sysroot-call-link and consensus identity
batch 17 evidence. The special context representation remains open.

## Comparison and coordinator handoff

Candidate for unwind evidence is .gcc_except_table
[0x2242a0,0x2242b4), **20/20 raw**, no relocations. No new text membership.
The existing store reproduces 198/221 raw, 197/197 outside six four-byte
compiler relocations. FDE 0x111cd48 matches 61/72 raw, 60/60 outside its
CIE distance at +4 and PC32 references at +8 and +17. Shared CIE 0x103d604
matches 28/32 outside its personality reference. The references are checked
separately. No placement bytes are inserted. No parent compiler match,
component completion or gate change.

## Offline replay from root

```sh
p=research/work-items/RE-008-node115-nested-consensus-048-proof
python3 "$p/verify.py" >work/n48-replay.log
cmp "$p/offline.log" work/n48-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/n48cargo" cargo +1.95.0 test --offline --locked --manifest-path src/node115-execution-projection/compact-five/Cargo.toml --target x86_64-unknown-linux-gnu -j 2
```

The verifier rejects two redirected landing pads and a shortened interval
in private copies of authenticated LSDA inputs. Both child tests passed.
make doctor passed. On initial base 9db3ecb8ae make verify failed independently
at tools/verify_packets.py with Packet file digest mismatch for
../../../src/exchange/src/perp_trade_limits.rs. After main refreshed, make doctor and make verify both passed on the tested base. No shared changes or full
suite claim. Only this README, build.sh, verify.py, offline.log and their
relative manifest are intended.
