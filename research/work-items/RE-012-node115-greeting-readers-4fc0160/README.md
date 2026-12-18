# RE-012 #3927 | Which work runs inside the two shared greeting reads?

Node-runtime, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c7571fdad1 plus this lane's [outer readers](../RE-012-node115-replica-counter-5648a30/)
and [initial comparison](../RE-012-node115-timed-greeting-4f30d10/).
All addresses are ELF VAs and ends are exclusive. Static only, MIT probes.

## Evidence

[Caller map](../RE-008-node115-panic-window-readers/) and
[lock profile](../RE-012-node115-lock-profiles/) give the paths from the
gossip handler and the writer-side exchange at 0x4fcad22. The two inner
callbacks each have two direct call sites. [Replay](census.py) verifies
those instruction bytes and unique overlapping FDEs.

| Callback | Call sites | FDE | LSDA | Raw equal | Outside relocation fields |
| --- | --- | --- | --- | ---: | ---: |
| 0x4fc0160..0x4fc08ab | 0x4f24af8, 0x4f252c6 | 0x1313f58 | 0x386e54 | 1676/1867 | 1663/1663 |
| 0x4fc2330..0x4fc2961 | 0x4f27a48, 0x4f28216 | 0x13140fc | 0x387018 | 1440/1585 | 1429/1429 |

The lock is at first capture +0x6a8 and the data at +0x6b0. The second
capture supplies the pool at +0xb48. In the live read a lookup through
0x5a39880 tests whether the worker at hand has the same registry. A null
worker goes through 0x4f09cd0 with the TLS accessor at 0x64b7070 pointing
to 0x5a398a0. A different registry goes through 0x59e8790. On a match
the loads at 0x4fc02b3 and 0x4fc0431 get the record pointer at +0xb00.
The first scalar loaded from record+16 goes at output+24 before the pair
at record+24 goes at output+8. The first output word is 2^63. This
specifies 32 bytes of a 160-byte result. The tracked branch copies it
at 0x4fc0480 before reading the stamp at 0x4fc0486, then copies again
from rsp+0x1f8 after the delay calculation.

In the snapshot read, 0x4fc2450 and 0x4fc2577 call 0x59ebeb0 with
the address [second capture +0xb48]+128 and the protected data.
The returned 40 bytes move before the stamp load at 0x4fc25a7 in the
tracked branch. The untracked path materializes -16 at 0x4fc2480
and jumps to the shared lock xadd at 0x4fc26c6. The tracked path
materializes it separately at 0x4fc26bf. Cleanup calls 0x4f30670.

## Implementation and comparison

[view.rs](view.rs) uses a shared timing wrapper, a guard consumed in
a closure and an early return for absent tracking. The live build uses
rayon-core ThreadPool::install and a scalar plus two-word array in
the result variant. The snapshot build models the pool word as a
reference and the dispatch boundary as an opaque call. The two builds
use the same [writer access](calls.rs) across a crate boundary. The
observer stubs model calling convention and unwind potential only.
Names, Rust types and the original crate boundaries remain inferred.

The initial live model had four instruction moves and the snapshot
was 1576 bytes. The new live profile's secondary snapshot is still
1583 bytes. Only the separate snapshot profile reaches the complete
target interval. Two fresh builds per selected profile agree on the
object exports. Across two FDEs there are zero raw matches and two
relocation-qualified matches. No alternate or cleanup gets credit here.

[Raw objects' function bytes](bodies.bin) are concatenated in table
order. [Records](census.json) retain raw difference offsets, hashes,
object symbols, FDEs, exception tables and all 51 and 39 operands in
offset order. The only exclusions from aligned .text equality are
four bytes per object relocation of kind 2, 4 or 9 with addend -4.
Each target displacement must resolve to the listed VA. Literal bytes,
memcpy import, TLS word and indirect slots are checked. The two LSDA
ranges of 128 and 100 bytes agree. After excluding length, CIE and
placement pointers, the FDE programs agree except for four additional
trailing DW_CFA_nop bytes in the snapshot object. The target personality
slot is 0x64efa28. CIE and linked unwind layout remain open.

[Results](offline.log) include 3452 low-bit mutations, one per byte,
and four shortened or extended inputs, all rejected. Giving the writer
accessor an inline hint changes the tracked copy source to rsp+0x80
(object offsets 1038 and 1039). A single array moves the scalar stores.
Returning the untracked pair as a tail expression loses the separate
-16 move (1578 bytes and different LSDA). Acquire and Relaxed loads
give the same live code, as does borrowing tracking later. These
observations cannot identify the original atomic ordering.

## Reproduce

From the repository root with the locked caches on Linux x86-64.
[build.sh](build.sh) uses rustc 1.95.0, four codegen units, checked
overflow, PIC libraries, ThinLTO and a no-op linker. Use fresh output
directories. Pass --write to the first comparison to regenerate.

```sh
d=research/work-items/RE-012-node115-greeting-readers-4fc0160
CARGO_TARGET_DIR="$PWD/work/locks10" cargo +1.95.0 build --offline --locked --release --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml -j4
CARGO_TARGET_DIR="$PWD/work/ray12" cargo +1.95.0 build --offline --locked --release -j4 --manifest-path research/work-items/RE-002-node115-deps-wave-join-owners/Cargo.toml -p rayon-core
for i in a b snapshot1 snapshot2 tail early array acquire late; do
    mode=$i
    case "$i" in a|b) mode=live;; snapshot*) mode=snapshot;; esac
    bash "$d/build.sh" "work/final13$i" "$mode"
done
rustc +1.95.0 -vV
python3 -c 'import elftools,sys;print(sys.version,elftools.__version__)'
python3 -B "$d/census.py" --builds work/final13a work/final13b work/final13snapshot1 work/final13snapshot2 --controls work/final13early work/final13array work/final13acquire work/final13late work/final13tail
python3 -B "$d/census.py"
python3 -B -m unittest tests.test_abci_greeting_115
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

No gate change. Bound destinations do not establish helper identity,
full data or vtable ownership, original linker layout or whole-component
coverage. Next compare the object for the snapshot dispatch itself
against 0x59ebeb0 and check its result cleanup against 0x4f30670.
