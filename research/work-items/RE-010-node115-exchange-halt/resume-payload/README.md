# RE-010 #3920 · What survives the owned lookup error handoff?

DEX registry on Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 716e5c012b53ba7be79f78f64b16f2126dc55968. The earlier comparison
returned the payload separately while leaving the dispatcher descriptor
zero. The new resume_payload.rs comparison fragment under
src/node115-hip3-disabled-record/comparison fills the defined fields
and keeps the returned String as sole owner.

## Reproduce

At repository root with two fresh work names, using the same offline
dependencies as [resume-bytes](../resume-bytes/). Only local Rust runs.

~~~sh
q=research/work-items/RE-010-node115-exchange-halt/resume-payload
for i in A B; do
  python3 -B "$q/check.py" resume-payload-$i >work/payload-$i.log || exit 1
  cmp "$q/offline.log" work/payload-$i.log || exit 1
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/node115-hip3-disabled-record/Cargo.toml
~~~

## Findings

The [log](offline.log) includes versions, flags, source identities,
target bytes, parent FDEs and case hashes. Static interpretation starts
at VA 0x2c48f3c inside [0x2c47660,0x2c4d2e9). The 0x68 error produced
by 0x421a8b0 crosses 0x2c4faf0 and takes the branch at 0x2c48f85.
0x2c4a19f writes pointer and length to output +32 and +40, then
0x2c4a1a4 and 0x2c4a1a8 write tag and capacity at +16 and +24.
Instruction file offsets are VA minus 0x1000.

Each 155-byte record prepends 24 bytes to the prior owner projection.
Only the missing variant defines these words here. Other variants
use a zero placeholder. Nonempty pointers are checked against the
fresh owner and for distinctness from the consumed input on each side
before replacing that word with zero. Empty pointer 1 is compared
directly. No addresses are dereferenced after drop. New fixtures include
embedded NULs, multibyte inputs, spare capacity 19 and 99–101 bytes.
The old Rust path fails the first pointer assertion. The joined build
matches all 848 records. Incrementing the length corrupts all 204 misses.

## Failure boundary and limits

Five null allocator injections in the static model take the error slot
0x64df498 with (1,size). The branch at 0x141e26b leads to 0x141e251,
which exchanges arguments for the terminal call to 0x5c827a0.
A synthetic sign-bit length injected at 0x421a943 instead selects
(0,2^63), 0x141e280 and the capacity overflow message at 0x456d73.
This control is unreachable with a valid admitted string. Both stop
before the terminal helper body, without copy, stake or dispatcher
error stores. Three dependency bodies compare against already placed
rust-alloc evidence from RE-001-node115-reserve-growth. No new window
or gate requested. Rust allocation failure itself is untested. Equality,
normal allocation, copies, drop and stake remain hooks in the parent
model. Three crate tests passed. Next isolate the 0x43cd290 searcher
call in the 425 versus 467 byte resolver comparison.
