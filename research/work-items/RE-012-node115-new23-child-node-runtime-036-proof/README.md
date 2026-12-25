# RE-012 #3927 · Who owns a completed Peers reply while the poll measures elapsed time?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `989d665b6bf56d0d1cff0bdaa12b744fb720b766`. Worker new23-child-node-runtime-036.
Change types: non-ui. MIT. Only this README, verify.py, offline.log and
MANIFEST.sha256 change. Static ELF virtual addresses throughout.

## Proof of change

The [owned collection](../../../src/node115-peers-response-set/owned/src/lib.rs)
uses the composed response decoder for rows and the parent for limits and
errors. Its tests additionally use the frame reader. The [owned proof](../RE-012-node115-part-node-runtime-08-proof/)
established deque and tree construction. The [high RPC proof](../RE-012-node115-runtime-high-rpc-reply/)
covers 0x5a6bed6 with a different 288-byte reply destructor. The
[transport decoder](../RE-012-node115-transport-response-decode/) describes
0x26b1000. The [timeout drops](../RE-012-node115-nested-timeout-drops/)
map the enclosing future states. Here the new result is the protected
interval and complete saved reply binding at **0x2ae0869** to the lower
18-byte wrapper and its 165-byte callee. The owner inventory lists
0x2ae0100 as a node-runtime lead. The seed list is empty.

### Observations

* 0x2ae0454 calls 0x2b69d20 with destination rsp+0x1d0. The prior decode
  chain is anchored by calls at 0x2b6aa53, 0x26ff308 and 0x2e467ea.
  The collection wrapper 0x2dd2980 calls the shrink and tree helpers.
  The selected outer decoder stores qword 4 at 0x2e46815. The exchange
  publishes byte 0x44 via 0x2b6abea and 0x2b6aba9. These anchors reuse
  the successful decode interpretation. The new byte trace starts at
  the exchange return, conditional on that result.
* Byte 0x44 passes both unequal branches against 0x46 and 0x45.
  The verifier propagates byte positions through the scalar and SIMD
  moves, including overlapping stores for bytes 1 through 7. It checks
  all 72 positions separately at rsp+0x128 and the normal return via
  r12. Only the low 40 bytes of the inner response are needed for tag
  and collection. Copying padding does not establish its contents.
* FDE 0x117c2a8 selects LSDA 0x25e588. The ULEB row at 0x25e5cf
  covers [0x2ae06b1,0x2ae06ee), with landing pad 0x2ae085e and
  action zero. Its only calls are the registered Timespec::now and
  Timespec::sub_timespec. The protection ends exactly at the second
  return PC. The earlier future drop at 0x2ae04de is outside this row.
  The pad saves the exception in r12, passes rsp+0x128 to 0x2a94660
  and joins cleanup at 0x2ae08aa. The normal path returns the value
  without calling that wrapper.
* At 0x2a94660, 0x44 advances the pointer eight and jumps to 0x2ab86b0.
  There the unsigned subtraction and conditional move turn qword 4 at
  rsp+0x130 into 1. NEG of the next qword sets OF only for signed MIN.
  That path adds 16 to the inner pointer and tail-jumps to 0x2470e10
  with the three words starting at rsp+0x140. Otherwise NEG clears CF
  for zero alone, which returns. A positive capacity loads the pointer
  from rsp+0x140 and passes capacity times 24 and flags zero to the
  RELATIVE slot 0x64df4a0. The tree helper uses the same slot and a
  232/328-byte size selection. See [raw output](offline.log).

### Interpretation and registration candidate

This binds the owned Peers form to unwind cleanup during elapsed-time
measurement. A completed response remains owned across both calls.
The small allocation uses capacity even though the logical count is
elsewhere. The tree consumes a root descriptor in the same storage.
Allocator and BTreeMap roles use the existing registered comparisons.
The zero branch describes capacity zero, not every empty deque.

Coordinator candidate: annotate `node115-dcopy-2a94660` field +0xe
as the lower result-to-reply cleanup via 0x2ae0869, then
`node115-harness-rematch-05-2ab86b0` field +0x36 as the tree tail.
The latter harness reports a differing Drop symbol. The observed
target has the registered 0x2470e10 drop-in-place specialization
(845/849 raw in the catalogue). No source symbol identity is inferred
from a shared layout. The verifier rereads both archived Rust bodies,
their relocation records and all seven operands. Raw equality remains
10/18 and 145/165, with 28 differing bytes confined to seven four-byte
fields (ELF kinds 4 PLT32 and 9 GOTPCREL). No placement, byte changes,
new coverage or gate credit. No new Rust excerpt or synthetic Cargo edge.

## Tests and runtime logs

Replay from repository root with the hydrated ELF and FDE index.
Python 3.12.3, Capstone 5.0.7, pyelftools 0.32 and rustc 1.95.0.

```sh
p=research/work-items/RE-012-node115-new23-child-node-runtime-036-proof
python3 "$p/verify.py" > work/036-replay.log
cmp "$p/offline.log" work/036-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --locked --offline -j2 --target-dir work/b036 --manifest-path src/node115-peers-response-set/owned/Cargo.toml
```

All three owned integration tests passed, including corrupt duplicate
rejection. The static verifier checks eight actual FDE ranges, internal
direct jump boundaries and selected edges. It rejects three independently
corrupted scratch inputs after digest validation, redirecting the LSDA to
another valid pad, moving the saved first collection chunk and changing
the result pointer adjustment. No captured code ran. `make doctor` passed.
`make verify` exited 2 in verify_packets with a digest mismatch for
`src/node115-frame-stream/src/lib.rs` on this base. An earlier checkout
f9da05f51b stopped on `src/node115-agent-erase-state/nonce.rs`. Neither
file changed here. Package tests and packet checks are isolated.

The byte trace assumes SysV nonvolatile registers and no aliasing of
unrelated stack locals across calls. It checks selected straight-line
moves, not arbitrary indirect control flow. The protected interval
establishes a cleanup destination without establishing a thrown exception
or a live peer response. The concrete Rust type, source link placement
and complete unwinder remain open. Next validation would compare the
lower wrapper with a linked build resolving both local callees.
