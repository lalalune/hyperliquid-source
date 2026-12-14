# RE-012 — How does the node admit and serve gossip RPC requests?

Component `node-runtime`, Linux x86-64 node #115 only. The input is
`artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
All addresses are linked virtual addresses in hex. Ends are exclusive.
Only the independently authored Rust and offline fixtures were executed.
No captured execution, keys, live peer traffic or chain operations.

## Evidence

Change types: non-ui

Test results: [Offline output](validation.txt) records Linux x86-64, Python
3.14.10, Binutils 2.47, Rust 1.95.0, 33 runtime tests, 13 transport tests,
3 writer tests, 3 selected loopback tests, 17 catalogue and census tests,
inventory reproduction and the two builds. The earlier 101-row disk test
converged but took 224.76 s under concurrent filesystem load. The final
test exercises both requests and all 101 rows over TCP in memory and keeps
the original four-row ABCI root, EVM and restart checks. The repository test
runner was still running when the packet was assembled. No full-suite claim.

Proof of change: the earlier loopback responder used an opaque byte vector
per height. Client success in the target calls four typed writers, without
a per-client byte length. The new server round-trips that grammar including
timeouts, proofs and attachment vectors, emits the seven rejection forms,
and enforces both sets of quotas. The fixture path now rejects incomplete
contiguous batches before writing any heights. See the [fixed wire cases](../../../src/node-runtime/tests/gossip_rpc.rs)
and [nested writer fixture](../../../src/node115-replay-wire-encoder/tests/prefix.rs).

Runtime logs: [validation.txt](validation.txt) includes commands, outcomes,
negative checks and the lockfile collision. Compilation chatter, unrelated
warnings and absolute checkout prefixes are omitted. Initial verification
saw an unrelated foundation manifest in transition. A subsequent run passed.
Catalogue regeneration first encountered concurrent shard evidence drift,
then rejected the initial source record schema here. Both failures are
retained. The corrected record identifies both body hashes and the source
offset. Regeneration and the catalogue consistency check then passed.

## Reproduce

Run from the repository root with the pinned toolchain. The check uses
the existing FDE, ELF, compiler FUNC and byte comparison parsers.
`records.json` retains the full hashes of 23 surrounding FDEs and the
raw selected instructions and operands. Inspect a range with
`objdump -d -Mintel --start-address=0x5a5dbc0 --stop-address=0x5a5e281 artifacts/node/115/hl-node`.
The ranges and 57 cross-references were selected for this question.
This is not an exhaustive call graph.

```bash
set -eu
p=research/work-items/RE-012-node115-gossip-rpc-dispatch
d=work/runtime-gossip-115
make doctor
make verify
make reproduce
for n in 5 6; do
  CARGO_TARGET_DIR="$PWD/$d/rpc-build$n" cargo +1.95.0 rustc --offline --locked \
    --release --manifest-path src/node-runtime/Cargo.toml --lib -- --emit=obj
done
python3 "$p/verify.py" "$d"/rpc-build{5,6}/release/deps/node_runtime-*.o
export CARGO_TARGET_DIR="$PWD/$d/target"
for name in node-runtime net-utils node115-replay-wire-encoder; do
  cargo +1.95.0 test --offline --locked --manifest-path src/$name/Cargo.toml
done
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --lib --test e2e_node_runtime loopback
make catalogue-check
python3 -B -m unittest discover -s tests -p test_first_party_byte_census_115.py -v
python3 -B -m unittest discover -s tests -p test_node115_catalogue.py -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

### Integration blocker

Directly depending on the existing writer and reader alongside bincode-fork
failed before the typed success test could compile. Cargo cannot write two
path packages named `node115-u64-reader-state` with the same version into
one lockfile. To repeat the failure in a disposable directory, run
`mkdir -p "$d/probe"`, `cp "$p/probe.toml" "$d/probe/Cargo.toml"`,
`touch "$d/probe/lib.rs"` and `cargo +1.95.0 check --offline --manifest-path "$d/probe/Cargo.toml"`.
The two library sources have identical SHA-256
`fd6afd281a93e28074d355f28306c340bb88c2f492ebc3501a879874d65c4cb2`.
Changing Cargo flags cannot unify different path identities. The two
manifest-only bindings under `src/node-runtime/wire/` point to the existing
Rust libraries. One selects the existing bincode reader, the other binds the
writer to that same Client type. No imported tree, pinned standalone graph
or submodule changed. The node-runtime and hl-node locks each resolve one
of each package as shown by the metadata excerpts.

## Observations

* At 5a6243d the constructor stores `gossip_rpc_block` then an ASCII s.
  At 5a5e310 the worker stores the first 16 bytes of `gossip_rpc_requests`
  and overwrites the suffix starting at 15. Both pass 60 to 4784130 through
  slot 64e7360. It multiplies the clamped seconds by 1000 and stores the
  period at +158 and the initial quotient 0x757b12c00 / 60000 at +160.
  Each caller installs the callback at +168 (5a62486 and 5a5e362).
  Vtable 64b8500 slot +18 resolves to worker 5a5e290. Its IPv4 key goes to
  the child, which passes its d28 receiver, e14 IP and decoded request at
  5a61503..5a6153f through 64ebfb0 to 5a5dbc0.
* The listener and handler read UTC via 64e0990. The quotient must increase
  for the reset through 5617370 to 59db990, which clears the occupied count
  at +140. The listener charges one against 1000. The handler charges the
  inclusive span against 10000. Both call 59db3a0. A true callback bypasses
  charging. Otherwise +amount and +1 saturate at 59db4c3 and 59db554.
  The reload at 59db629 branches to false on unsigned less or equal.
  Both early reporting exits at 59db655 and 59db665 preserve AL=1, and the
  longer reporting arm restores AL=1 at 59db6a3. Excess requests count.
* After listener charging the worker compares the tag at +68 and IPv4 at
  +69. Exact match selects +540 (reserved parent), otherwise +220. At
  5a5e384..5a5e3cc the two constructors pass (16,2) and (2,2). 47710e0
  doubles RSI for the global packed word at +30. RDX travels through stack
  +70, +b8, +168 to output +30. On acquisition 4770f40 takes one global
  permit then passes base+8 and the address through 4774c50 to 47849c0.
  That helper supplies +28 of this inner base to 476fb90. Its vacant arm
  doubles the selected value for the IP's packed word. Failure refunds the
  global permit via 5ce5310. Both failure paths reach stream drop 5a50650.
  The two returned permits move together at 5a601ff..5a60223.
* The child propagates 1000 through e40, e48 and e70 to frame and decode.
  Client sites 2b6a7d2 and 5a6b620 choose 120 for status, 10000 for peers
  and 10000000 per inclusive round, capped at 1000000000. Underflow,
  increment overflow and multiplication overflow select the cap.
* The handler checks membership via 4fac7e0, exact 127.0.0.1 or a private
  IPv4 address. Subtraction borrow precedes unsigned span >99. Only then
  can a request consume block budget. Empty cache, lower bound failure
  (start <= first parent) and upper bound failure (end > last key) follow
  in that order. Jump table 939ed4 and the RIP loads in 5aaa0c0 bind the
  seven Display messages. Table and ring selection meet at 5a5e10d.
* Cache update 5a5d5a0 compares the selected linked QC round, clears on
  mismatch and inserts the saturating successor of the QC round or timeout
  field. The removal loop checks 150001 and 150000 at 5a5d7f0 and 5a5d820.
  The tree path at 4de4376 calls 51d9c50, which repeatedly follows the
  leftmost +118 child. See [cache fields](../RE-014-gossip-cache-update-115/)
  and [range bounds](../RE-012-node115-gossip-range-bounds/).
* Successful ClientBlocks calls 4fb65f0 via 5aaa9d9. It shares the four
  child targets 59681d0, 5967060, 4e055d0 and 5b56e10 with the replay
  writer at 4fb5ce0. The final attachment vector is mandatory on this
  path. See [grammar](../RE-001-node115-client-block-success-grammar/),
  [replay writer](../RE-017-node115-replay-wire-writer/) and
  [peer ordering](../RE-012-node115-peers-response-set/).

## Implementation and comparison

`src/node-runtime/src/gossip_rpc.rs` uses the existing BucketGuard and
IpSemaphore. The ordinary and reserved permits stay alive through the
response write. The ordered map models retained keys and gaps on valid
input. Physical ring/tree conversion, contended scheduling, owner fallback
on an empty cache, telemetry and destruction order are unresolved.
The typed query returns decoded, unverified clients. The consecutive-height
adapter in `peer_sync.rs` and `hl-node/src/peer_loopback.rs` still uses
synthetic ByteVec blocks. Its predecessor assumption applies only there.
No consensus validity or public peer interoperability follows.

The integrated Counter constructor's R_X86_64_PC32 reference selects a Rust
closure specialized on the node's IPv4 policy. Both builds (release, opt 3,
one CGU, panic abort, no final link) produced identical objects. The entire
52-byte FUNC and 5a39840..5a39874 FDE are raw equal. No relocation, branch,
helper or data operand is masked. The predicate has no external references.
`rebuilt.hex` comes only from the compiler output. Controls mutate each of
the 52 bytes separately, a call, a LEA and the permit GOT addend.
The release counter and response methods have different extents from
59db3a0 and 5a5dbc0 (607 versus 852 and 3678 versus 1729). Their work is
partitioned differently. Neither receives identity credit. Before the startup error variants were
integrated, the response method measured 3773 bytes. Its negative comparison
is preserved in the log. The callback matches in both revisions.

Only this one callback enters the registry. No milestone change is requested.
At registration the 97 runtime comparisons covered 20,382 selected bytes. Total
function ownership, complete code and data identity, helper and relocation
closure and whole ELF equivalence remain open. The next question is how
the client reacts to partial ranges and selects a replacement parent.

### Recheck after integrating connection admission

Changes in the shared Cargo graph changed both compiler-generated Rust
symbol hash suffixes. Reusing the original object filename could select
a stale object. Use separate empty target directories per profile as
above. The [log](validation.txt) retains both exact name pairs. The
record compares the paths before the disambiguator. Each build follows
its own complete local symbol and relocation to the callback. No
instruction or relocation is hidden by this change. The 52-byte body,
constructor operand offset and two other measured function sizes agree.
