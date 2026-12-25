# RE-006 #3915 · Placement of both #115 order unlink functions

Worker part-orderbook-06, tested base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only this packet changes. It adds a static placement verifier, its output and
crate test results. No registry, source, dependency or gate change.

## Result for integration

Existing orderbook windows `node115-re006-obws-58dfbc0` and
`node115-re006-obws-58dff20` each cover one 860-byte FDE. The current
catalogue has 804 raw equal positions and 788 equal outside 18 four-byte
relocations in each. The verifier predicts all 36 fields from evidence
outside the two functions. Of 144 relocation bytes, 112 differed and 32 already matched.
The prediction accounts for all 144. The unplaced objects remain
1,608/1,720 raw equal. Candidates for placement evidence only, zero new extent.

## Evidence and method

* The assigned dependency-free no_std crate has a single library unit with
  eight tests and a bounds integration test. It stops at event growth and the
  nonzero priority byte. The caller passes a level pointer and branches on the
  returned tag. Four direct calls and the immediate dword tag-2 branches are
  decoded in offline.log. The two owners test the saved byte at rsp+0x118.
  The zero edge and normal return from the level+0x50 helper converge at the
  level+0x70 load. FDE starts and ranges are decoded from .eh_frame using
  the indexed FDE addresses and checked against actual instruction boundaries
  and internal immediate branch destinations.
* The compiler comparison uses the separate existing
  [workspace reconstruction](../RE-006-node115-orderbook-ws-thinlto/)
  and its locked ThinLTO build, including its l1, ext and allocator inputs.
  It compiles the two unlink_order instances and three peers in one object.
  Body hashes, RELA offsets, types and addends must agree with windows.json.
  The log includes both unmodified object bodies in hex. Each field ends at
  the end of a decoded instruction. The signed comparison uses S + A - P
  with P the field VA and A = -4. S denotes the effective reference address,
  including GOT slots for type 9, direct or PLT destinations for type 4
  and RIP-relative data for type 2. No code bytes are written.
* For 13 fields per body, identical symbol and relocation kind in the
  disjoint link and insert FDEs at 0x58df360, 0x58df790 and 0x5911b30
  yield a single destination per binding. All peer bytes outside their
  own RELA fields must agree. Link+379 and link+1031 distinguish the
  event-specific grow and cleanup pairs. Offsets after plus signs are decimal.
* Four location bindings per instance use the source roles in unlink.rs
  (lines 27, 39, 43 and 29), checked against compiler location records,
  and target file/line/column tuples established in
  [the original unlink packet](../RE-006-node115-book-order-unlink/).
  R_X86_64_RELATIVE records resolve the file pointers. Two identical
  sequences start at 0x642f810 and 0x64b64c8. Both link peers reference
  the first two records of the latter sequence at fields 948 and 961.
  The next three records give the quantity and neighbor locations.
  Insert+618 independently selects level.rs line 32 column 54.
  This is a role-based mapping. The source location payloads differ.
* For the last field, the [foundation removal record](../RE-001-node115-map-removal-references/)
  at index 21 supplies a 613-byte pattern. Excluding its two open rel32
  fields at 455 and 557 leaves a unique indexed .text FDE match at
  0x4de02d0. The mapping of PriorityMap::remove to this specialization
  uses the earlier side-call identification. The harness helper is a model
  (167 bytes locally), while the independent foundation pattern is 607/613
  raw equal. Neither helper implementation is credited here.

## Replay from repository root

With the pinned offline Cargo cache and work/index/node-115-fde.tsv available,
run the following commands. Doctor and verify passed on the base. Doctor
reported analysis ready and exact rebuild unavailable.

```sh
make doctor
make verify
p=research/work-items/RE-006-node115-part-orderbook-06-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR="$PWD/work/ob-tests" cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-book-order-unlink/Cargo.toml -- --test-threads=1
python3 "$p/verify.py" >work/ob-replay.log
cmp "$p/offline.log" work/ob-replay.log
```

The verifier builds with RUSTFLAGS='-C save-temps' and cargo +1.95.0 build
-j2 --release --target x86_64-unknown-linux-gnu --offline --locked.
For each owner it flips one bit separately in each target field in a
temporary comparison buffer and requires exactly that field to fail.
The other cluster fails at 369/564/671. Swapping the event plans fails
only at 296/827. The tests exercise the standalone model including vacancy,
saturation, neighbor rewrites and the priority boundary. No captured code
runs. The proof concerns reference placement only. GOT contents, unwind
tables beyond extent checks, helper equivalence, full wrapper behavior,
whole-node identity and component acceptance remain open.
