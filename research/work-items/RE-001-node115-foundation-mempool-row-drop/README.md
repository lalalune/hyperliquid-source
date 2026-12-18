# RE-001 #3906 · Mempool row cleanup and the transaction argument

Foundation / rust-core. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9a8b13e0d1. Do the JSON map and sequence callers select a
cleanup passing the entire timestamped item or the transaction inside it?

## Observations

One .text FDE [0x36d35d0,0x36d3693) in ELF VAs. Direct calls at
0x373419f, 0x375d47c, 0x376bb5b, 0x376f5fb and 0x37727b2. The last and
second are in the [JSON sequence and map visitors](../RE-001-node115-foundation-json-mempool-rows)
at 0x37725a0 and 0x375d140. The cleanup reads pointer and length
at +32 and +40, adds 16 to the pointer at 0x36d35e6, then advances
by 352 per item. The empty loop skips the first call. Capacity at +24
controls release of the buffer through slot 0x64df4a0. The normal
call at 0x36d3600 and unwind call at 0x36d3660 reach 0x3d85960.

## Comparison and limits

The [existing MIT probe](../RE-001-node115-foundation-json-book-pairs/mempool/vector.rs)
retains readers for a transaction and a vector of transactions alongside
the address and timestamped vector. Both visitors qualify in both
contexts (518/570 and 798/870 raw). Without the two additional readers
the caller-selected 195-byte drop passes the pair base and names the
(Time, TransactionSigned) drop. Offsets +22 through +30 decimal fail
outside relocations. With them, both callers select the same local
195-byte drop, pass the field at +16 and name TransactionSigned.
The nested destructor remains a miss at 1049/748 bytes in either case.
This supports the field offset and call boundary. It does not identify
the full transaction behavior or resolve every caller's type.

Two builds agree across 16 local objects. 173/195 raw and 171/171
outside six four-byte PLT32 and GOTPCREL fields with addend -4.
[census.json](census.json) includes bindings, CFI coordinates and LSDA.
Replay compares CIE and FDE outside the personality, CIE reference,
initial PC and LSDA pointer. Personality and LSDA are checked separately.
An opcode mutation and one-byte shift fail. Each displaced operand
mutation passes the mask and changes the destination list.

The body hash is already known. The [layout probe](../RE-001-node115-foundation-struct-vec-drop-variants)
already has five copies. 0x3d55930 and 0x452ea50 share all six
destinations. At 0x485fac0, 0x57daa90 and 0x594ceb0 the two calls
reach 0x5b11010. See [offline.log](offline.log). No additional
helper credit or gate change.

## Existing registration

At 8310eb9258 the top-level byte registry already includes
`node115-i3929-hse-36d35d0` from
[the earlier packet](../RE-002-node115-tokio-vec-container-probes)
using a stand-in vector layout. The initial shard-only lookup missed this
entry. The overlap check caught it before commit. Replay checks the
same extent, target digest and compiled body hash against that packet.
This comparison adds the caller and field evidence above. No new
window or additional bytes are counted.

## Reproduce

Linux x86-64 from the repository root with fresh outputs. rustc 1.95.0,
opt-level 3, ThinLTO, 16 units, overflow checks, v0 symbols and locked
offline dependencies. Python 3.12 with assertions, Capstone 5,
pyelftools, GNU c++filt. Static only.

```bash
pool=research/work-items/RE-001-node115-foundation-json-mempool-rows
mp=research/work-items/RE-001-node115-foundation-json-book-pairs/mempool
b=research/work-items/RE-001-node115-foundation-mempool-row-drop
for i in a b; do
  bash "$pool/build.sh" work/pool74$i
  bash "$mp/build.sh" work/memp74$i work/pool74$i
done
bash "$mp/build.sh" work/memp74c work/pool74a control
python3 -B "$b/rebuild.py" work/memp74{a,b,c} >work/mp74.log
cmp "$b/offline.log" work/mp74.log
(cd "$b" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$b" --verify
```

Initial capture uses rebuild.py --write only. Keep the existing registration.
