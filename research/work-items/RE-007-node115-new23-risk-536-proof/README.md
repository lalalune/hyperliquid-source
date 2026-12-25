# RE-007 #3916 · node #115 user-time touch placement

Tested base 7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db plus this packet
and src/node115-risk-user-time-touch/l1/tests/touch.rs. Linux x86-64
artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT verifier and test. No production, catalogue or gate edits.

## Replay from root

    p=research/work-items/RE-007-node115-new23-risk-536-proof
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 "$p/verify.py" >work/new23-risk-536.log
    cmp "$p/offline.log" work/new23-risk-536.log

Requires indexed node, pyelftools, Capstone, GNU ar and rustc +1.95.0.
Build and test each use cargo +1.95.0 with --release --offline --locked
-j2 -p user_time_l1 in src/node115-risk-user-time-touch and a fresh
work directory. Only the independently built Rust test runs. Cargo progress
is on stderr. Symbol suffixes may depend on build environment.

## Placement evidence

RE-007-i3916-risk-user-time-touch registers risk 0x447ebf0..0x447ede4
with eight unresolved fields. The seed list is empty. The prior three
GOT callers (0x2bf6c92, 0x54d3ad2, 0x54d9797) remain outside this proof.
The independent batch path in RE-007-node115-margin-table-id-apply
provides a disjoint peer at 0x4477d00. Its iterator, hash, lookup, entry,
drain and cleanup call sequence gives six role assignments using four
distinct destinations. The verifier checks registered helper labels,
full body digests and extents. Peer cleanup also supplies a PLT stub
confirmed via JUMP_SLOT and two references to the unique .got RELATIVE
slot for the registered panic_in_cleanup. The log shows these xrefs before
the touch comparison. For peer, entry and touch we read actual PC-relative
FDE starts and ranges and check full decode and local direct branch targets.

The role mapping is an inference tested against all eight held-out fields.
The object comes from the actual l1 library with its other_entry and
other_get codegen anchors and four release codegen units. bin only calls
anchor. For each symbol the verifier computes signed little-endian
destination + RELA addend - field VA, using the stub for unwind and the
slot for GOTPCREL. No touch operands enter the predictions. No executable
bytes are patched. offline.log retains the full function hex, relocations,
raw differences and target instructions. The unlinked object agrees at
470/500 bytes (two zero bytes within fields). All 468 literal bytes and
32 predicted bytes agree. Flipping bit zero in each of eight input fields
separately and in the first opcode gives nine isolated failures.

## Behavior and limits

The Rust integration test covers empty input, sorted consumption across
multiple tree leaves, duplicate collapse, occupied preservation, vacant
insertion, an excluded record and the three time words. At 0x447ed64
the target writes four bytes at +0x70 and eight at +0x68 after or_default.
Foundation 0x4717ed0 has a separate occupied branch and a vacant path
staging 0xf6401a at +0x68 before calling 0x3ec8320. The stand-in derives
zero Time instead. The subsequent overwrite hides this difference on
normal touch return. Record field names and the date interpretation remain
inferred. Bucket stride is 0x98. The local indexmap 2.10.0 / hashbrown
0.15.4 / equivalent 1.0.2 build differs from catalogue helper provenance
(indexmap 2.7.1 and hashbrown 0.15.2). Helper placement uses registered
node bodies, without claiming the local helper implementations match.
No new FDE coverage, linked image, unwind metadata or runtime equivalence
claim. Coordinator candidate is a placement upgrade for existing
node115-risk-user-time-touch-447ebf0 only.

## Independent failures during sync

make doctor passed. make verify reached packet digest mismatches for
src/node115-frame-stream/src/lib.rs on 989d665b6b and, after a timed-out
attempt, src/evm-rpc/src/handlers.rs on ad6844e07f. The command
python3 tools/run_tests.py --only tests/test_risk_user_time_touch_115.py
passed two checks but failed test_rebuild_is_identical on records.json
drift after the body equality check. Reproduced with touch.rs removed.
The old log and this build differ in relocation symbol suffixes. The new
proof logs actual names and resolves by helper role, without asserting
metadata identity. These failures remain outside the edits.
