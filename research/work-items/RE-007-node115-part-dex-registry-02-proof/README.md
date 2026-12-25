# RE-007 #3920 · HIP-3 disabled record placement

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial checks on `7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db`. Worker part-dex-registry-02.
Fresh proof build at `9db3ecb8aeb997a60d0e196669550811521923cf`.
Boat synced the crate test base to `91fcc29cc492e69603a187bfca572386dc39fd7f`.
On that revision 14 crate tests passed and running proof.run with the retained
first build objects reproduced the fresh log byte for byte. Doctor passed again.
The combined retry timed out during make verify after 120 seconds.
This packet adds a static link proof, verifier and two offline logs only.

## Result for integration

Candidate upgrade to the existing dex-registry Hip3State row
`[0x2bc06a0,0x2bc08f9)` in RE-007-node115-dex-registry-identity-batch-4.
505/601 raw bytes before placement, 601/601 after GNU ld, +96 equal bytes,
zero new extent. All 12 PLT32 and 12 PC32 fields have addend -4. No mask.
The separately linked 16-byte switch has four PC32 entries. No data coverage
credit requested. The original batch checked destinations decoded from the
subject. Here the link inputs come from outside that body. No registry edits.

## Observations and method

* The authenticated unwind extent is 601 bytes. In the metadata FDE at
  0x2bc1e40, 0x2bc2170 forms r14+0xd0 in rsi before the direct call at
  0x2bc217f. The verifier decodes complete bodies, checks direct branch
  destinations and verifies switch arms at instruction starts. The seed
  catalogue supplies no address seeds.
* Rebuild the existing batch-4 Cargo harness, cfg keyed,gm,newtype_call,
  three codegen units. Use its registered unlinked source digest to select
  among repeated monomorphizations. Two distinct patterns occur. The other
  differs at six non-field bytes. This does not identify a unique Rust type
  instantiation. The verifier imports the existing build and ELF readers.
* The 0x2bc0db0 limits and 0x2bc47f0 fee encoders supply direct call
  witnesses for the length, string, uint and newtype symbols. Recheck
  the first four against RE-002-node115-rmp-encode-link. Select the bool
  symbol from the same wave20 A family in RE-002-node115-rmp-shared-link
  in the low image copy below 0x3000000. Verify full helper hashes and
  FDE sizes. The association of the harness newtype wrapper with the
  captured serializer is an interface inference from the fee writer.
  Batch 5 independently qualifies 164/172 bytes at 0x226f130. The local
  189-byte wrapper itself is different and receives no identity credit.
* Recover strings from RIP-relative loads in the separate 0x2bc0900
  encoder, including the shared m label. Check deploy_time in the exact
  gap between last_settlement_time and n_reserve_deployments_used.
  Locate the switch by searching aligned .rodata for the unique four
  relative entries solving the object's arm offsets at this FDE base.
  This uses the target data layout. Switch equality is a consistency
  check on that search.
* Globalize referenced local names with objcopy, assign absolute symbols
  in a GNU ld script, retain only the compiler text and switch sections
  with ld -r, strip unused symbols and let ld apply the relocations.
  Compare the resulting sections byte for byte. No subject displacement
  enters placement. offline.log includes object and linked hex, relocation
  roles, helper evidence and disassembly. Reject a flipped opcode, one
  flipped byte in each of 24 captured fields and a one-byte truncation.

## Scope and replay

The assigned crate's lib.rs encodes the successful record using the path
dependency node115-date-time-display. native.rs bounds the prefix,
metadata.rs handles presence and headers, limits.rs and schema.rs project
related fields and associations.rs handles collection views. The separate
comparison sources cover admission and resume projections. The link result
belongs to the registered serde harness. It establishes no compiler identity
for the hand-written crate, allocation failures, enclosing dispatch, helper
internals, unwind payload or whole node. No captured execution.

Run from repository root with rustc 1.95.0 (59807616e), GNU binutils 2.42,
Capstone 5.0.7 and pyelftools 0.32. The initial offline build lacked chrono
0.4.46. Cache preparation used cargo +1.95.0 fetch --locked --target
x86_64-unknown-linux-gnu in the batch-4 harness, fetching that crate and
parity-scale-codec and its derive at 3.8.0. All proof builds use offline
locked Cargo with two jobs.

```sh
p=research/work-items/RE-007-node115-part-dex-registry-02-proof
make doctor
make verify
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-hip3-disabled-record/Cargo.toml --target-dir work/d02/test
python3 -B "$p/proof.py" > work/part02-replay.log
cmp "$p/offline.log" work/part02-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Doctor passed. Baseline make verify exited 2 at tools/verify_packets.py
with `Packet file digest mismatch: ../../../src/exchange/src/perp_trade_limits.rs`.
Run the remaining checks independently. rust.log retains named passing
test lines from the assigned crate. No full suite or gate claim.
Final retained-object replay and 14 tests on b7c77ee10c6e5eb5212efa3bbcd372419c3abc8e passed after trimming the trailing space on the ret log line.
