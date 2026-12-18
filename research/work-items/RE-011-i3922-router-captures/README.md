# RE-011 #3922 · RPC factory and service captures

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component evm-rpc. Initial reference def114e978. Which capture layout and rollback order account for
both tables around the router installation? Seven new dependency extents.
No change to the identity gate.

## Reproduce

Run at repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12, pyelftools 0.33, Capstone 5 and GNU binutils 2.42.
The first Cargo step is needed only for an empty cache.

```sh
set -eu
p=research/work-items/RE-011-i3922-router-captures
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path research/work-items/RE-011-i3922-evm-rpc-server-macro/Cargo.toml
python3 -B "$p/rebuild.py" >work/router-captures.log
cmp "$p/offline.log" work/router-captures.log
for r in 2df56f0:2df5766 2e067c0:2e068d2 2cfe810:2cfe892 2dd6ae0:2dd6b4e 2e332e0:2e33348 2e4c690:2e4c7c2 2cfe6a0:2cfe801; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} artifacts/node/115/hl-node
done
```

[Verifier](rebuild.py) contains exact build commands. It uses the
existing server-macro lockfile offline, jsonrpsee-core 0.26.2 and
tikv-jemallocator 0.6.0. A separate [support crate](support.rs) supplies
two opaque Arc payloads. [Router model](wrapper.rs) compiles at -O,
overflow checks on, 16 units, ThinLTO, cold callsite threshold 60,
save-temps and linker=true. No node or probe execution. Use --write for
records and binary regeneration, --register for the overlap-checked
evm-rpc shard update.

## Evidence

- Change types: non-ui
- Proof of change: [Raw unplaced object bytes](captures.bin) and [input hashes, symbols, raw differences, FDEs, unwind, table slots and RELA](records.json).
- Runtime logs: [Offline replay](offline.log).
- Test results: Two fresh compilations agree. Adding a fourth captured handle changes all seven sizes. Short bodies, flipped first opcodes and omitted fields fail. Each reference shifted by eight passes masking and fails exact placement.

## Observed

ELF virtual addresses, exclusive ends. Follow the [permit trace](../RE-011-evm-permit-routing-115/)
and [table survey](../RE-006-i3915-service-bracket/). Each target RELATIVE
slot is paired with a compiler ABS64 relocation to the corresponding
function symbol. The remaining data bytes match, including size and alignment.

| Table | Size / align | Drop | +24 | +32 | +40 |
|---|---|---|---|---|---|
| 0x6450488 | 40 / 8 | 0x2df6920 | 0x2cfe810 | 0x2cfe4c0 | 0x2cfe6a0 |
| 0x6451368 | 32 / 8 | 0x2deb7d0 | 0x2e4c680 | 0x2e4c690 | 0x2e332e0 |
| 0x6452f78 | 1368 / 8 | 0x2dfcbc0 | 0x2e3cb60 | | |
| 0x6452548 | 32 / 8 | 0x2dfd210 | 0x2cf1200 | | |

* The factory stores the constructor at +32. The constructor moves the
  first 32 bytes to a new box and returns the second table. The factory
  and service clones allocate 40 and 32 bytes respectively. Both call
  0x2e067c0, as does the service call at 0x2e4c6a3.
* At 0x2e067c0 three locked increments check for a nonpositive result
  and trap at 0x2e0686e. The first two pointers are written before the
  third increment. Input +24 selects the null path or allocation of
  32 bytes and a call to 0x2a0fa60. On unwind the temporary allocation
  can be freed and counts released in reverse order through 0x64e2290,
  0x64e86c8 and 0x64e86c0. The distinct Arc symbols agree across bodies.
* The call at 0x2e4c690 builds two boxed futures. It copies 272 bytes
  of request, places the cloned 32-byte service at future +272 and
  initializes the byte at +616. It boxes 1368 bytes with table 0x6452f78.
  The outer 32-byte object contains state zero, the inner fat pointer
  and 0x2e06920, with table 0x6452548. The unwind calls resolve to
  request cleanup and the two corresponding destructor slots. Both
  memcpy fields use the ELF import at 0x64df508.
* At 0x2cfe6a0 the factory calls the function pointer at +32, then
  deallocates 40 bytes. The request is saved on the stack before
  calling the returned service slot +40. The result includes the 272-byte
  request, the cloned fat pointer at +272, a cleared byte at +320 and
  null at +288. Cleanup for the stack request and original service
  uses distinct panic pads. The model separates prepare from build to
  reproduce this cleanup scope.
* Ordinary destruction goes forward through the first two captures and
  0x2dfdf20. The compiler emits two separate tail jumps to 0x2df56f0
  in the two table destructors.

| FDE | Role inferred | Bytes | Raw equal | Outside RELA | Fields | LSDA sites |
|---|---|---:|---:|---:|---:|---:|
| 0x2df56f0..0x2df5766 | capture drop | 118 | 94 | 90 | 7 | 5 |
| 0x2e067c0..0x2e068d2 | capture clone | 274 | 234 | 234 | 10 | 5 |
| 0x2cfe810..0x2cfe892 | factory clone | 130 | 104 | 102 | 7 | 4 |
| 0x2dd6ae0..0x2dd6b4e | constructor | 110 | 87 | 86 | 6 | 3 |
| 0x2e332e0..0x2e33348 | service clone | 104 | 76 | 76 | 7 | 4 |
| 0x2e4c690..0x2e4c7c2 | service call | 306 | 238 | 238 | 17 | 8 |
| 0x2cfe6a0..0x2cfe801 | shared request | 353 | 304 | 301 | 13 | 9 |
| Total | | 1395 | 1137 | 1127 | 67 | 38 |

Each has one masked match among same-length FDEs. Each object extent
matches the target FDE with equal unwind comparison including CFA, sites
and filters. Only compiler PC32, PLT32 and GOTPCREL four-byte fields are
masked. Writing reference minus four minus field VA gives exact bytes.
GOT references use slot addresses, with the destination checked separately.
The support rows exclude the two jumps (321 masked candidates each), ready
(189 candidates), prior factory consumer, Methods destructor and
boxed service drop at 0x2ddbe20 (node115-w20-unattributed-a-2ddbe20).
For large twin sets the record gives SHA-256 of the sorted JSON start list.

## Inference and limits

A move closure over two Arc handles and real Methods reproduces both
the incremental stores and rollback. The wrapper and trait names are
local models. Payload identities, their inner destructors and the
original source syntax remain unknown. Call placement does not establish
the identity of helper implementations, the allocator, PLT or linker.
Two modeled waits allow rustc to overlap future
storage. A leading bool models a request niche. This reproduces the
constructor without establishing the original request type, number of
awaits or poll semantics. Both future polls
and drops, request cleanup and transform remain open. Their
compiled sizes and hashes are retained as boundaries. Request, pending
response and callable bodies are placeholders. This is static evidence
for the listed extents only. No whole-component or ELF equivalence claim.
Can the mapped future at 0x6452548 reproduce the 142-byte drop at 0x2dfd210?
