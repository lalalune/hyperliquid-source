# RE-002 #3929 — socket2 0.5.7 in the #115 Hyper accept path

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `f7af0efa5b74dcab057d07570eaa72276c5af13e`. Scope is the
vendored-crates caller, its socket2 edge and cleanup. This packet adds
the static verifier, its stdout, this report and a relative manifest.
No registry, shared source or gate changes.

## New observations

The [Hyper census](../RE-002-i3929-hyper-tokio-tracing-log-census/README.md)
locked **0.5.10** for Hyper 0.14.29. Switching that dependency to **0.5.7**
reproduces the entire unlinked 2,877-byte poll_accept body in bodies.bin
at offset 23765. Its ELF relocations and linked data give stronger tests
than this equality. The current catalogue reports 2,509 raw agreements
and 368 differing bytes for node115-i3929-htk-2e6ba40. The rebuilt object
reproduces that result. Evaluating 21 of 92 four-byte expressions independently
accounts for 84 of those differences, leaving 71 fields and 284 bytes open.
No target operand is used to construct a binding. No code is patched.

* Fourteen PLT32 fields reference local drops (7 Error, 2 TcpStream,
  4 pinned boxed Sleep and 1 Sleep). The object section names bind to
  exception tables in the same codegen unit. Searching the entire target
  .gcc_except_table for contiguous source tables in object order finds
  two unique runs. Target FDE pointers map each member back to code.
  The verifier uses the index for lookup and reads the actual FDE length,
  CIE pointer, PC-relative start, extent and LSDA pointer from the ELF.
  It checks the four drop bodies outside their own relocations. The stream
  and listener tables are identical individually. Their order within the
  run is an inference tested against both caller edges.
* Four GOTPCREL fields use unique named GLOB_DAT slots for setsockopt
  and __errno_location. Two PLT32 fields use the PLT jump through the
  _Unwind_Resume JUMP_SLOT. All comparisons evaluate S+A-P with the
  appropriate slot or entry as S. Raw log rows give offset, numeric x86-64
  kind, addend, symbol and destination (dash means unresolved).
* One PC32 field at +0xa6c uses the linked probe symbol's Location.
  Its RELATIVE path ends in socket2-0.5.7/src/sockref.rs at 89:9.
  The unique vendor suffix at file offset 0x437c76 agrees with
  [build provenance](../RE-002-build-provenance/provenance-115.json).
  The path, full target length and compiled coordinates select one
  RELATIVE record at 0x6458ff8 before checking the caller. The message
  alone occurs twice. The [inventory](../RE-002-node115-vendor-inventory/source-coordinate-results.json)
  tested one coordinate for line bounds. The build uses its archive pin
  ce305eb0b4296696835b71df73eb912e0f1ffd2556a501fcede6e0c50349191c.

### Candidate data for coordinator review

No overlapping data rows found in the tested byte catalogue. Both runs
are literal, relocation-free LSDA sections including emitted padding.
The log preserves all bytes and per-FDE boundaries.

| Half-open target range | Bytes | Source tables |
| --- | ---: | ---: |
| [0x28b1f0, 0x28b288) | 152 | 5 |
| [0x28b2a8, 0x28b3b4) | 268 | 4 |

The intervening 32 bytes do not fit the next 44-byte source table.
Do not join the runs or infer whole-unit identity. The final 164-byte
caller table at 0x28b310 is also unique alone. Caller and helper FDE
records (84 and 52 bytes) agree outside the CIE backpointer and actual
PC32 relocation fields for start and, where present, LSDA. No personality
function equivalence or independent placement of the FDE records claimed.

### Cleanup inferred from the decoded call-site table

The helper call at 0x2e6bff2 and SockRef panic call at 0x2e6c4b5 have
action zero and landing pad 0x2e6c53c. If entered, it saves the exception
and drops the stream at rsp+0x18 via 0x2e6b220. The keepalive logging
call at 0x2e6c264 has a different pad at 0x2e6c52d. It first loads the
error at rsp+0x68 and calls 0x2e6b0c0, then joins stream cleanup at
0x2e6c53f. Both routes resume via 0x63f0a50 assuming normal drop returns.
The cleanup calls themselves map to action 1 at 0x2e6c577. These are
static unwind routes. No claim that a given operation throws. The verifier
decodes full bodies, checks internal direct jump boundaries and traces
these two cleanup paths. Indirect control flow remains open.

The rebuilt Hyper PLT32 symbol selects the socket2 helper object among
two linked socket2 releases. At the observed call destination 0x5c68520
its 227 bytes have 215 raw agreements and zero residual differences after
four named GOT expressions. This confirms the registered helper result.
The [prior comparison](../RE-002-node115-whole-dep-socket2-proof/README.md)
found indistinguishable helper copies, so the call displacement itself
stays unresolved in our count. Release attribution remains contextual.
No evidence here excludes local edits elsewhere, proves the private lock,
identifies the exact original compiler flags or recovers the forked client.

## Evidence

Change types: non-ui

Test results: Linux AMD64, rustc +1.95.0, Capstone 5.0.7, pyelftools.
Run from the repository root with work/index/node-115-fde.tsv available.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-socket2-0-5-7-proof
make doctor
make verify
python3 "$p/verify.py" >work/sock-replay.log
cmp "$p/offline.log" work/sock-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

Doctor passed. Base make verify passed artifact and import checks then
failed verify_packets on ../../../tools/node115_lu_bintableinit_caller_6sites.py
(expected bfb3bc89…, actual b2a27354…). Packet replay and manifest checks
are independent. Full suite and GitHub checks remain with integration.

Proof of change: [offline.log](offline.log) includes object hex, ELF
relocations, comparisons, landing pads and two rejections. Changing byte
44 of the actual caller LSDA in memory moves the landing pad one byte
inside an instruction. Substituting the equal-size listener for the stream
fails the independent displacement check. No node or probe execution.

The original offline build lacked log 0.4.35. For preparation only, copy
the census harness to work/sock/harness, run
`cargo +1.95.0 update --offline -p socket2@0.5.10 --precise 0.5.7` there
and, if needed, `cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu`
with the pinned archives available. The verifier performs the copy and
update itself for an already populated cache. It checks the entire lock
delta and uses `RUSTFLAGS="-C save-temps" cargo +1.95.0 build -j2 --release --offline --locked`
with work/sock/build as target directory. The existing licensed harness
uses thin LTO, overflow checks, opt-level 3, Hyper tcp with socket2 all,
libc 0.2.191 and a separate socket2 0.6.5. Upstream terms remain unchanged.
