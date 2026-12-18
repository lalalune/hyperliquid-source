# RE-011 #3922 · Receipt collection and cleanup

Component evm-rpc, base c6d8d05a4c. MIT. Linux x86-64 hl-node #115,
artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can one Rust conversion explain the two receipt handlers' 40-byte stride,
partial last-word copy and exceptional cleanup? The [earlier probe](../RE-011-i3922-evm-rpc-vec-in-place-residual/)
gave 222, 367 and 330 bytes against 202. This probe adds two complete
rust-alloc dependency comparisons. No first-party or gate credit.

## Reproduce

From repository root, Linux x86-64, Python 3.12.3, pyelftools 0.33,
binutils 2.42, rustc 1.95.0 (59807616e). Use the offline Cargo cache for
the [LogData probe](../RE-011-i3918-evm-logdata-drops-raw-equal-115/Cargo.lock).
The replay builds its locked dependencies with ThinLTO enabled and uses
bytes 1.11.1 and tikv-jemallocator 0.6.0. The full rustc arguments in
[rebuild.py](rebuild.py) include edition 2021, -O, overflow checks,
ThinLTO, save-temps and linker=true. Static only. Neither the captured
node nor the probe is run.

```sh
set -eu
d=research/work-items/RE-011-i3922-receipt-collector
(cd "$d" && sha256sum -c MANIFEST.sha256)
RAYON_NUM_THREADS=4 python3 -B "$d/rebuild.py" >work/receipt-replay.log
cmp "$d/offline.log" work/receipt-replay.log
for p in 231d650:231d71a 27870e0:27872b7 2a238e0:2a241de 2a26d40:2a279c6; do
    objdump -d -Mintel --start-address=0x${p%:*} --stop-address=0x${p#*:} artifacts/node/115/hl-node
done
```

Use --write for records and unplaced bytes, --register to register the two
new comparisons through the shard writer. The replay adapts the MIT
[server release](../RE-011-i3922-server-release/) comparison.

## Evidence

- Change types: non-ui
- Runtime logs: [Offline results](offline.log), [raw differences, input digests, call bindings and unwind data](records.json), [object bodies](collect.bin).
- Test results: Two independent builds per configuration agree. Shortening each FDE, flipping its first opcode, removing the first relocation or shifting its destination by one fails. The same-length identity conversion has 19 unmasked byte differences.
- Proof of change: Both new FDEs match uniquely among all #115 FDEs of the respective lengths. The five helper comparisons below have prior registrations and are excluded from the totals.

ELF virtual addresses with exclusive ends. The [receipt tables](../RE-011-i3922-receipt-cancellation/)
at 0x6445638 and 0x64456e0 point at +24 to 0x2a238e0 and 0x2a26d40.
The block and transaction receipt polls compute end as base + count × 40
at 0x2a241a1 and 0x2a2798c. They pass base, base, capacity and end
on the stack via RSI at 0x2a241d9 and 0x2a279c1. Both call 0x231d650.

| Complete FDE | Raw equal | Outside RELA | Candidates |
| --- | ---: | ---: | ---: |
| 0x231d650..0x231d71a | 181/202 | 178/178 | 1 of 156 |
| 0x27870e0..0x27872b7 | 447/471 | 447/447 | 1 of 91 |

At 0x231d678 an empty range skips the loop. Otherwise 0x231d680
loads a word at +32 and two vectors at +0 and +16. Stores leave the
last six bytes of each stride untouched. At 0x231d6a3 the iterator's
current pointer reaches end. The call at 0x231d6ce clears the iterator
before the capacity, base and new count return. The helper resets
capacity to zero and the pointers to 8. Its nonempty remainder path
walks 80-byte entries, frees arrays with capacity scaled by 32 and
calls the function at table offset +32. This path also handles a
panic during element destruction. A fully consumed input reaches
the empty branch here.

## Implementation and comparison

[collect.rs](collect.rs) models a change of receipt type retaining
the log vector, a u64 and two single-byte fields. The control returns
the original type and moves all eight bytes at +32. Only the distinct
type projection matches in this pair. Gas, status, kind, address and
topic labels are inferences. Neither the source type names nor exact
field meanings follow from copy widths alone.

16 codegen units reproduce both new bodies. There are zero raw-equal
functions, two relocation-qualified and zero unmatched over these two.
All 625 bytes outside twelve four-byte PLT32/GOTPCREL fields agree.
Raw equality is 628/673. Placing each signed displacement using its
symbol binding and addend reproduces the complete target. No relaxation.
The unwind comparison checks the CIE, personality, frame program and
LSDA including all ten call sites. The replay also follows these edges.

- Normal and exceptional paths both call iterator drop 0x2829630.
  It and 0x27870e0 reach 0x277e690 during unwind.
- The landing pad at 0x231d6f7 drops the destination through 0x2302a30,
  which calls 0x2310540. The 16-unit probe emits a 512-byte guard.
  One unit reproduces the 172-byte guard and its nested drop separately.
  These are separate comparisons, with no single-build link claim.
- 0x277e690 and 0x2310540 share one stored 239-byte body. Each reaches
  0x2309a30. All five prior helpers match through their recorded
  fields and unwind tables. The many equal-length matches for these
  drops make the call destinations important.

## Limits

The dynamic bytes destructor, allocator, panic runtime and unwind PLT
remain boundaries. Matching displacements checks those references only.
The precise runtime tables, original compilation partition, surrounding
poll implementations, whole ELF layout and complete component denominator
remain open. Next follow the transaction poll's indexed receipt at
0x2a279cd and the block poll's projection after 0x2a241f6.
