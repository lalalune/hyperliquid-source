# RE-008 #3926 closed publication cleanup

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on base `2d65fbbc2e27abef5b81df19bac953bd982b7eb6` with the accompanying
src/node115-execution-publication/{lib.rs,cleanup.rs} changes. The crate has
one library, no external dependencies, and uses std Arc and BTreeMap for
projection ownership and segment storage. The existing publish and send
interfaces still stop at the original boundaries. Queue::send_with_cleanup
continues the previously opaque BeforeClosedPayloadDrop case.

## Observations

The raw .eh_frame records in offline.log use signed PC-relative starts
and a shared CIE at 0x103d604. The parent calls send at 0x2af76e6.
The closed edge at 0x2cedc92 reaches NEG on the saved first word.
Only signed minimum falls through to AL=5. Otherwise the reassembled
176-byte argument goes to 0x2ca03a0 at 0x2ceddbc. Normal return decrements
handle+16 and clears EAX. The separate unwind call at 0x2cedde5 is excluded.

Within [0x2ca03a0,0x2ca0751), following ordinary branches with returning
calls reaches 162 instructions and one RET at 0x2ca0651. In order, with
record offsets in hex and W denoting a little-endian qword,

* W(10) rows at W(8) have stride 32. Each uses a descriptor at row+8
  and calls 0x2447f90 until the output first word clears. Nonzero W(0)
  selects a call via 0x64df4a0 with W(8), W(0)<<5 and zero.
* W(28) calls to 0x2310be0 start at W(20)+8 with stride 64. Nonzero
  W(18) selects the same indirect slot with W(20), W(18)<<6 and zero.
* The descriptor at +98 feeds the 0x2447f90 loop before W(30) dispatch.
  NEG overflow selects 0x2474870 on record+38. Zero and signed minimum
  plus one bypass both operations. Other words select the indirect slot
  with W(38), W(30)<<5 and zero.
* 0x24726c0 on record+50 precedes another descriptor loop at +68.
  Both inline loops still run on a zero leading word, ignoring the tail.

## Interpretation and limits

Release and drain are inferred roles. The visitor summarizes whole loops
over valid initialized data, passing numeric tokens without dereferencing
them. It assumes returning helpers and sequential access. Helper internals,
native allocation ownership, unwinding, concurrent send, receiver and wake
effects remain open. Adding Returned0 affects exhaustive Sent matches.
Candidate for coordinator review is the normal cleanup path of the 945-byte
FDE at 0x2ca03a0. No compiler identity, registerable byte count or gate claim.

## Evidence

- Change types: non-ui
- Test results: Run the following from the checkout root on Linux x86-64
  with Python 3.12, pyelftools, Capstone 5.0.7 and Rust 1.95.0.
  The verifier runs cargo +1.95.0 test --offline --locked -j2 --target-dir
  work/c14-build --manifest-path src/node115-execution-publication/Cargo.toml
  in debug and with --release. Eight tests passed per profile.
- Proof of change: Two new tests compare ordered batches against the
  decoded offsets, distinct lengths and capacities, four W(30) cases,
  wrapping handle count, empty descriptors and sentinel/open bypasses.
  The comparison is semantic and manual across 79 checked instruction sites.
- Runtime logs: offline.log contains raw static checks, four rejected
  post-authentication mutations and Cargo output. No captured code ran.
  Boat sync was blocked by unrelated untracked function-owners files.
  No assigned paths differed upstream. Full integration suite deferred.

```sh
make doctor
make verify
cargo +1.95.0 fmt --manifest-path src/node115-execution-publication/Cargo.toml -- --check
python3 research/work-items/RE-008-node115-execution-publication/verify.py --target artifacts/node/115/hl-node
d=research/work-items/RE-008-node115-part-consensus-14-proof
python3 -u "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
