# RE-011 #3922 · Transaction and block snapshots for eth_estimateGas

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. No captured executable, chain or RPC access. Independent MIT
Rust models use the published REVM 41 types. No acceptance gate changes.

## Evidence

The two new `evm-rpc` dependency windows cover 1,640 bytes of complete functions.
All 1,592 bytes outside the 12 four-byte relocation fields agree. The two other
functions are corroborating comparisons and receive no new credit.

| Start | Role | Bytes | Raw equal | Relocation fields | LSDA rows |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x2a00be0 | Transaction clone | 1,207 | 1,163 | 11 | 7 |
| 0x2a18f20 | Block and configuration clone | 433 | 429 | 1 | 0 |
| 0x22b1f80 | Signed authorization collector, prior window | 416 | 392 | 6 | 2 |
| 0x29ed080 | Access-list drop, prior window | 128 | 120 | 2 | 0 |

[Offline log](offline.log) and [records](records.json) include compiler results, source
and target hashes, caller sites, ELF operands, exception tables and negative controls.
The [registry shard](../../byte-windows/evm-rpc-simulation-transaction.json) references
unplaced object bodies in [bodies.bin](bodies.bin). No target bytes fill the relocations.

## Observations

* The estimate worker at `0x2a07040` calls `0x2a00be0` four times. The first call at
  `0x2a078e0` copies from stack +0xa00 to +0x730 and writes 21,000 at +0x808.
  The call at `0x2a08234` uses the same buffers and writes r12 at +0x808. This is
  +0xd8 in the copied transaction. A 288-byte transfer follows at `0x2a08271`.
  [transaction.rs](transaction.rs) checks all 14 TxEnv offsets at compile time.
* At `0x2a08254` the worker clones a second input from stack +0x360 to +0xe0.
  The earlier 336-byte copy at `0x2a07257` initializes that input. The word store
  of 0x0101 at +0x4a3 sets the two flags that [environment.rs](environment.rs)
  places at configuration +0x63 and +0x64. The gas cap at +0x480/+0x488 and block
  limit at +0x3f0 agree with the configuration and block field offsets.
* The block clone increments the reference count through +0x130 and traps if the
  increment produces a nonpositive value. Its only relocation names memcpy.
  The config uses the three optional REVM features independently supported by
  [the opcode comparison](../RE-002-i11389-revm-optional-cfg/README.md).
* Both workers call `0x2a04660`. Immediately before its call at `0x2a054b7` it
  constructs an owning iterator with stride 136. [authorize.rs](authorize.rs)
  uses real SignedAuthorization and Either types with the two-codegen-stage
  approach from [RE-012](../RE-012-i3921-alloc-vec-map-collect-22b1f80/README.md).
  Its compiled collector agrees with that packet's layout-only body. TxEnv's
  clone walks a 144-byte authorization row and copies 136 bytes on its signed path.

## Interpretation and limits

The data support an estimate retry that snapshots TxEnv and the block/configuration
before changing the gas limit. The three feature flags explain the observed layout.
Byte equality does not uniquely identify source type names or the complete feature graph.
The live-vector invariant explicitly exposes the single-allocation slice bound to LLVM.
Without it the transaction clone compiles to 1,348 bytes. The block clone built at
optimization level two gives 446 bytes. Neither control qualifies.

[check.py](check.py) resolves the exact cross-object vector clone symbol called by
the transaction model. That helper is 472 bytes in this build versus 368 bytes at
`0x23229b0`. An earlier Rust allocation packet registered that callee separately.
This build does not establish its body. The local access-list cleanup matches
`0x29ed080`. Two indirect Bytes calls retain their method selectors, but the live
vtable identities are unknown. Caller FDEs and end-to-end execution remain outside
this comparison.

Unwind checking uses the repository parser. Both clones have matching CFA programs,
CIE, personality and LSDA data. TxEnv and the collector have four extra terminal
DW_CFA_nop padding bytes in the object. This is recorded explicitly as `padding`.
Each relocation must have the known kind, symbol, operand and destination. Checks
reject shortened FDEs, LSDA corruption, changed opcodes, altered indirect dispatch,
omitted relocation fields and masked redirects.

## Reproduce

Run from the repository root with Python 3, Capstone 5.0.7 and the pinned ELF.
Rebuilding also requires Linux x86-64, Rust 1.95.0, GNU c++filt and the crate cache
for the existing locked journal harness. The build enables three optional features
in a temporary copy and verifies the unchanged lockfile. It compiles the models
in two distinct empty directories and separately builds the negative controls.

```sh
d=research/work-items/RE-011-i3922-simulation-transaction
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/check.py"
python3 -B "$d/check.py" --rebuild
python3 -B -m unittest tests.test_i3922_simulation_transaction_115
```
