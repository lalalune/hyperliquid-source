# RE-009 · #3910 · Error cleanup and Rayon receivers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is what the Storage producers can pass to eight `error_drop`
and two `trait_method` instructions in
[the dependency census](../RE-009-i3910-indirect-dep/records.json).

**Eight calls are excluded on the checked producer paths. Two have finite
sets of candidate callees for the checked snapshot launch.** All ten keep
their global `dynamic` classification. No new windows, code bytes, runtime
coverage, whole-program closure or milestone credit follow from this result.

| FDE start | Transfer PC | Result for these producers |
| --- | --- | --- |
| `0x38f5e80` | `0x38f5e86` | The two observed Debug users borrow their error. |
| `0x44e0800` | `0x44e0806` | The four observed Debug users borrow their error. |
| `0x4e507a0` | `0x4e507a6` | The five observed Debug users borrow their error. |
| `0x3d56240` | `0x3d5628f` | A remaining scanner row lacks the required error variant. |
| `0x3d57b50` | `0x3d57b7e` | The growth landing pad passes the same inactive variant. Iterator double cleanup already depends on the preceding excluded call. |
| `0x3da4c20` | `0x3da4c49` | The initialized vector prefix has no matching error variant. |
| `0x3d87230` | `0x3d87266` | Reaching the row helper from that vector already requires the preceding excluded call to unwind. |
| `0x2a978d0` | `0x2a97a5e` | Published missing output has pair `(2,0)`. The old poll slot starts at 4. |
| `0x26e1660` | `0x26e16fa` | 44 possible visitor FDEs through slot 24. |
| `0x26e1660` | `0x26e1720` | 36 possible constructors through slot 32 on absent children. |

## Diagnostic metadata and actual drops

Each 8-byte thunk reads through the supplied address twice and tail-jumps
through method zero. The sole observed address reference for each is a
RELATIVE relocation at the beginning of a size-8, align-8 descriptor, at
`0x646eaf8`, `0x648c5d8` or `0x649dbd8` respectively. All 11 observed LEAs
of these three descriptors place one in RCX and an error spill address in
RDX. The same 43-byte unwrap message and the call to `0x1680c30` identify
the use. The helper pairs RDX and RCX on its stack. Its shim at `0x1687260`
uses metadata offset 24 to reach `0x1457040`, which forwards the pointee
to `0x14566a0`. This operation borrows the error for formatting.

If that panic unwinds, the LSDA pad instead reloads the error pointer
from the same spill and calls the first word of its **own** vtable. The
11 pad sites are separate instructions. Six reproduce the first-party
Storage result in [indirect-fp](../RE-009-i3910-indirect-fp/records.json).
Five other shared users are recorded only to check the descriptor census.

| Constructor | Error table | Object drop |
| --- | --- | --- |
| `0x14cbe80` | `0x63fa258` | `0x14cb740` |
| `0x14cc590` | `0x63fa198` | `0x14cb790` |
| `0x14cc070` | `0x63fa3a8` | `0x14cb850` |
| `0x4303220` | `0x6484648` | `0x3f46c90` |
| `0x4ece2a0` | `0x649e478` | `0x4ecddc0` |

`debug.uses` traces each pad back to its producers, and `debug.producers`
contains the allocation, store and six relocation targets of each leaf.
The `0x3915d30` caller uses the signed-minimum niche returned by `0x4468e30`
for a failed directory listing or formatted error. This assumes an ordinary
vector capacity. The `0x50dd9d0` and `0x50deb30` paths include aligned
format arguments passed via `0x5101070`. Their full return alternatives
are retained. Method names are inferred from usage and the existing
anyhow analysis. An owned trait object could invoke slot zero under
different ownership. Formatting internals remain outside this proof.

## Persisted slot rows

The scanner `0x3d4a1f0` decodes into `rsp+0xd0` via `0x3d48180`. Its
two outer-tag definitions are zero on success and one after writing
inner tag four on failure. Tag words are copied through `rsp+0x78` and
`rsp+0x80` to offsets 56 and 64 of a 96-byte row. Offset 72 holds the
candidate object. Growth at `0x43bbdb0` requests `max(4,2*cap)` rows,
alignment 8, via `0x43bd550`. It replaces capacity and data pointer.
The scanner writes both tag words before incrementing initialized length.

The exceptional growth edge releases the local payload only for a
nonzero outer tag. The other cleanup edges route vectors through
`0x3d55e60` or `0x3cfb490`. The caller `0x3c27d10` derives the end
cursor as `data + 96*len` and passes its iterator to `0x3d4c440`.
Normal and unwind exits advance the live cursor before releasing the
remaining range. The hot iterator loop biases the cursor by 160. Its
outer tag is at -104 and the inner tag at -96. On unwind that same
pointer addresses the **next** row's inner tag. The vector loop biases
its cursor by 96 and passes the next row base to its unwind helper.

Each dispatch requires a nonzero outer tag and a low 32-bit inner tag
of two. A success payload can contain two, but the outer check skips it.
A failure carries four. The two nested unwind paths also require an
exception from the excluded preceding object drop. This reasoning assumes
preserved initialized bytes across reallocation, valid lengths and
exclusive ownership of the rows.

## Archive point task

`0x26985d0` copies a successful decoded result only when the first dword
differs from two. On error it writes full words `(2,4)`. The optional
wrapper `0x2698f40` uses full-width two for missing/error outcomes.
The second word of that optional value can be unspecified. This width
distinction matters because the worker `0x2b2be60` compares the entire
first word with two, while the cleanup checks only its low dword.

At worker `+0x22b` the missing arm writes zero to `rsp+8`. Only the other
arm copies `rsp+0x98`. The pair is rewritten at `+0x29d` and `+0x2aa`
before either exceptional path to the local release at `+0x508`.
Unwinding the earlier Arc release at `+0x297` takes a different pad.
Normal publication uses the pair at `rsp+0x478` and `rsp+0x480` in a
stage tagged one. The panic arm selects tag three. Cancellation also
installs a result tagged three. The shared stage release at `0x2ab3c40`
forwards to `0x2a978d0` only for stage one and a result tag other than
three. The evidence records 16 stage-drop arguments, the six replacement
operations and both copies of each operation on normal and exceptional
paths. The factory initializes stage zero. Stage two denotes empty.

The header from `0x2b3ddb0` binds `0x6449510`. The handle stored by
`0x2a191e0` reaches `0x2e4b3d0`, which initializes `rsp+0x18` to four
on each call and passes its address in RSI through table slot 24.
`0x2b16f30+0xc1` would release the **old** output. The tag-four branch
skips that call. See [join-payload](../RE-009-i3910-join-payload/README.md)
for the separate panic-payload path. These statements assume the valid
point task, its unchanged header, ordinary exclusive stage transitions
and fresh poll buffers. Arbitrary poll callers and malformed stages
remain open.

## Snapshot dispatch through Rayon

[The earlier worker packet](../RE-009-i3910-a-root-dispatch/README.md)
recovered 74 capture pointers, two arrays of 59 singleton slices, 45
distinct metadata addresses and the serial launch. This replay checks
every record again. The first descriptor uses the pointer-block base.
Slots 1 through 58 use pointers 16 through 73. Grouping the first 16
captures is inherited from the prior analysis.

The additional step follows recursive and scheduled work. Represent a
pair of slices by `(D,n,S,n)` with a 24-byte destination and 16-byte group.
The caller `0x2b7f5b0` requires 59 entries and passes minimum length one.
`0x29f9300` checks its stop flag, halves `n` to `m` and guards both lengths
before splitting. Its serial path passes `(D,D+24n,S,S+16n)` in RDX.
The left input is `(D,m,S,m)` and the right input is
`(D+24m,n-m,S+16m,n-m)`. The split budget and migration can affect
whether to split. Neither changes this partition.

* The verifier traces all 21 words at each split call, including the two
  store alternatives reaching `+0x31b`. It follows scalar and SIMD moves
  using reaching writes, rejecting different origins at a merge.
* `0x2959d30` and `0x295d130` copy 168 bytes. `0x5bbfe20` publishes the
  callback and data pointer as a pair for ordinary and final queue cells.
  `0x2a14830` at payload bias 8 and `0x2a17900` at bias 0 both recover all
  21 words for `0x2957750`.
* `0x2957750` runs the left child with slice offset 104. It pairs
  `0x2a18510` with the first 88 bytes of the frame for the right child.
  A same-thread take compares both callback and pointer, then copies 144
  bytes including the prefix. The stolen callback and the same-thread
  path recover identical four-word slices and controls. Both subtract
  the two pointed-to counts to get `n-m`.
* The 117 possible interval nodes from `[0,59)` include the unsplit case
  and all 59 leaves. A stop can prune visits. In `0x26e1660` each singleton
  supplies data in R13 and metadata in R14. A child whose leading word
  equals `0x8000000000000001` is initialized through slot 32 with a
  24-byte return. Slot 24 then receives the same data and that child.
  A result other than four or a stop flag can end traversal.

`sites[].evidence.ordered_targets` retains duplicates by descriptor.
The 44 visitor and 36 constructor addresses are disjoint upper bounds.
There is no claim that every method runs. The argument assumes valid
nonaliasing slices, stable metadata, scoped job lifetimes, matching
callback/data pairs on dequeue and ordinary Rust callback behavior.
Scheduler synchronization, unrelated tasks dequeued at `0x2957750+0x239`,
visitor implementations and arbitrary indirect entrants remain open.

## Replay and controls

Run at the repository root with the pinned ELF and Capstone 5.0.7.

```sh
p=research/work-items/RE-009-i3910-traits35
python3 -B "$p/verify.py"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The default run compares every byte of `records.json`. The optional
`--write` replaces that record only after the checks succeed. The
[offline log](offline.log) is from one low-priority Linux CPU on an
existing Boat host. The verifier reads the ELF as data. There are no
byte masks or captured-code executions. `inputs` pins prior files.
`ranges` preserves 199 FDE and body hashes for callers, helpers and
destinations, including LSDA locations and the selected site tables.
These hashes identify observations. They confer no recompilation credit.

Ten controls include an in-memory decoder immediate changed from four to
two, a real visitor relocation replaced in a private map by its own
FDE-valid constructor, a wrong poll initializer, swapped method offset,
wrong descriptor drop, wrong destination stride, shifted callback
payload, a 60th group, and two tag tests. The latter exhibit generic
drop paths for forged `(1,2)` slot and `(2,2)` archive values, including
high-word counterexamples.

The reference census covers FDE-decoded near E8/E9 transfers,
RIP-relative LEAs and RELATIVE data addends. It does not establish
absence of computed pointers, unmodeled aliases or other indirect
callers. The instruction checks use the SysV ABI and the local
nonreturning panic and unwinding conventions. Normal allocator,
`memcpy` and unwinder behavior are assumed. No registry entry changes.
