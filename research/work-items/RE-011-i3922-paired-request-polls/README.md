# RE-011 #3922 · Two arguments in one request poll

Component evm-rpc. Linux x86-64 hl-node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. Base 6cd3e447ba, rechecked on 3c416e953e. Can the two block and
two indexed transaction polls match through the last landing pad?
The [one-argument comparison](../RE-011-node115-evm-rpc-identity-batch-7/)
left 9–14 differences in each of these four. No gate change.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12.3, pyelftools 0.33, binutils 2.42 and the offline locked
dependencies of [batch 4](../RE-011-node115-evm-rpc-identity-batch-4/).

```sh
set -eu
d=research/work-items/RE-011-i3922-paired-request-polls
(cd "$d" && sha256sum -c MANIFEST.sha256)
export RAYON_NUM_THREADS=4
python3 -B "$d/rebuild.py" >work/paired-replay.log
cmp "$d/offline.log" work/paired-replay.log
for pair in 2d04540:2d04ff8 2d058b0:2d062ec 2d07e10:2d087d6 2d0ab90:2d0b587; do
    objdump -d -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node
done
```

[rebuild.py](rebuild.py) contains the complete argument lists. Its
`--write` option emits the blob and records. Use `--register` to replay
and register through the shard writer. Each probe compiles RPC, service
and model rlibs then uses ThinLTO with the batch 6 allocator driver,
16 units, -O, overflow checks, save-temps and linker=true. Nothing
from the target or probe is executed. No Cargo graph is inferred.

## Evidence

- Change types: non-ui
- Test results: Two independent builds agree on all four records and the [unplaced code](polls.bin). The verifier rejects a changed opcode, omitted relocation and short body in each. Exchanging the positional decoders passes the masked comparison but fails placement. The alternative branch weight fails on code and exception tables.
- Runtime logs: [Offline comparison](offline.log) and [raw differences, hashes, bindings and controls](records.json).
- Proof of change: Four previously unmatched FDEs now qualify. Each is the only matching candidate among all #115 FDEs of its length. No helper or duplicate credit.

ELF virtual addresses, exclusive ends. The future table holds the
outer poll at +24. The handler table inside that poll holds the drop
at +0 and the inner poll at +24. The middle words give size and alignment.

| Method after eth_ | Outer table | Complete poll | Handler table | Inner poll | Frame |
| --- | --- | --- | --- | --- | ---: |
| getBlockByHash | 0x6450b48 | 0x2d04540..0x2d04ff8 | 0x6445600 | 0x2a23350 | 552 |
| getBlockByNumber | 0x6450b68 | 0x2d058b0..0x2d062ec | 0x6445670 | 0x2a24880 | 464 |
| getTransactionByBlockNumberAndIndex | 0x6450aa8 | 0x2d07e10..0x2d087d6 | 0x6445830 | 0x2a29d30 | 488 |
| getTransactionByBlockHashAndIndex | 0x6450ae8 | 0x2d0ab90..0x2d0b587 | 0x64457f8 | 0x2a29760 | 584 |

The registration routes and [handler drops](../RE-011-node115-evm-rpc-identity-batch-5/)
identify the methods. Both tables are rechecked against target relocations.
All four outer frames are 144 bytes, alignment eight, with drop 0x2dd7f30.
Each poll references evm_rpc/src/evm_rpc.rs at line 94 column 1 and
jsonrpsee-core/src/server/rpc_module.rs at line 634 column 18.

For example, 0x2d07fa5 calls the object reader 0x1d73c80.
The positional path calls 0x2d10a60 at 0x2d08062 and 0x2d10750 at
0x2d0808b. The cold paths reference number / BlockNumberOrTag and
index / Index in that order. The request creates a boxed handler on
success and calls through +24 at 0x2d08143. The failure path returns
an error payload. At 0x2d0831c the inner callback is dropped, then
0x2d08393 calls encoder 0x22d5be0. Their cleanup entries are 0x2d086d1
and 0x2d086cf respectively. The latter jumps to the former. The two
inner resumption panics use 0x2d086d9 and still need the callback drop.
This difference in ownership makes the exception destinations material.

## Implementation and comparison

[harness.rs](harness.rs) instantiates the repository's
[request decoder and poll](../../../src/evm-rpc/src/request_poll.rs)
with paired fields. [service.rs](service.rs) uses the block queries and
models the handler frame boundary. Both adapt the MIT batch 7 harness.
The separate service compilation uses `-Cllvm-args=-likely-branch-weight=1500`.
This empirical layout choice leaves the request and RPC crates at their
defaults. A weight of 1570 produces the same sizes and moves the landing
pads. A separate exploratory change weighting extension cloning instead
also matched .text but exchanged two panic pads in four LSDA rows per
poll. Only the service variant with matching exception tables is credited.
The original build flags and crate partition remain unknown.

| Start | Raw equal | Outside fields | RELA | Equal-length candidates |
| --- | ---: | ---: | ---: | ---: |
| 0x2d04540 | 2505/2744 | 2488/2488 | 64 | 4 |
| 0x2d058b0 | 2382/2620 | 2364/2364 | 64 | 2 |
| 0x2d07e10 | 2256/2502 | 2238/2238 | 66 | 4 |
| 0x2d0ab90 | 2308/2551 | 2291/2291 | 65 | 9 |

Four qualified, zero raw-equal bodies. 9,451/10,417 raw and 9,381/9,381
outside 46 PC32, 81 PLT32 and 132 GOTPCREL fields of four bytes each.
No relaxations. Placing the object fields at their checked destinations
reproduces all 10,417 bytes. Both four-entry jump tables per method
agree. All 124 LSDA rows, action filters, personality, CIE and decoded
frame programs agree. The block polls have four extra trailing DW_CFA_nop
bytes in their object FDEs, preserved in the records. Unwind pointers
are compared through their referents.

## Limits

The encoder, parsing callees, allocator, extension map and store remain
boundaries. Full and Transaction are layout witnesses. Private field
types, error internals and dynamic behavior remain open. The panic
locations identify target sites. The probe's source files and lines
differ. The vtable comparison checks the handler roles, size, alignment
and target addresses without claiming the service implementations.
Whole-image data placement, relocation and unwind identity and the
component denominator remain open. Next compare the estimate poll at
0x2d062f0 with the paired branch-weight control and its larger frame.
