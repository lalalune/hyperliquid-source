# RE-009 #3910 · Which dependency Bytes releases can a reader reach?

The [dependency ledger](../RE-009-i3910-indirect-dep/records.json) has
92 dynamic `bytes_drop` instructions in 44 functions. **Forty instructions
cannot run for an admitted block whose ommer count is preserved.** Twenty of
those forty also require a previous ommer release to unwind. The preceding
release cannot unwind for a valid stock descriptor under the capacity,
pointer and allocator conditions below. These exclusions overlap.

All 92 remain globally dynamic. The target is Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This work used the ELF as static data. There are no registry, function
ownership, byte coverage or milestone changes.

| Receiver in [records.json](records.json) | Sites | Required field or cursor |
| --- | ---: | --- |
| Signed transaction input | 35 | Five disjoint arms in each of seven destructors |
| Header extra data | 15 | Entry +0x40, or +0x48 after a height |
| Ommer extra data | 20 | Header j in body, j less than count |
| Remaining ommer on unwind | 20 | Earlier i less than j, protected release at i threw |
| System receipt log data | 2 | Present receipt and an initialized log |

[verify.py](verify.py) uses the original PC and function hash, verifies each
actual FDE end, decodes the instruction stream, and rebuilds predecessor
sets with jump tables and LSDA cleanup edges. The `sites` array is unique by
`(start,pc)`. Each row retains its empty global targets. `receiver` gives the
layout and local guard, `conditional` states a particular preserved input
condition with its targets, and `excluded_if` limits that PC on specified paths.
The separate `predicates` apply only if the corresponding value reaches that
specific field. `receivers` includes the checked instructions and incoming
references. The census found 280 calls, 46 jumps and two slots. It covers
the underlying static direct-user scan, which cannot rule out other addresses
held in data or reached through indirect code.

## Value origin and release

Each descriptor has 32 bytes. The table, payload pointer, length and owner
word begin at offsets 0, 8, 16 and 24. At each site the table's +0x20 slot
receives the owner address, pointer and length in rdi, rsi and rdx. The
[prior EVM comparison](../RE-009-i3910-evm-receivers/) is replayed for
the licensed Bytes 1.11.1 text, relocated table entries, clone promotion
and release paths. The original table survives a successful clone, even
when the owner word changes.

| Successful constructor or preserved source | Original table | Original drop | Returned clone's drop |
| --- | --- | --- | --- |
| Exact Vec, zero length | 0x6403fc0 | 0x161bce0 | 0x161bce0 |
| Positive exact Vec, odd allocation address | 0x64040c0 | 0x161c3f0 | 0x161bc50 |
| Positive exact Vec, even allocation address | 0x64040e8 | 0x161c4c0 | 0x161bc50 |
| Spare capacity, including length zero | 0x6404008 | 0x161bc50 | 0x161bc50 |
| Frozen mutable buffer with this table | 0x6404170 | 0x161cf00 | 0x161cf00 |
| Static one-byte object at 0x63f7a48 | 0x63f7a20 | 0x1464380 | 0x1464380 |

* `0x161cc70` has four reaching definitions at its return table store.
  Capacity and length equality selects the exact case. Length zero there
  gives pointer 1 and owner 0. With spare capacity a distinct allocation
  stores the pointer, capacity and a count of one. No allocator parity
  assumption removes the odd case.
* In `0x1463900`, two RELATIVE fields point from the static descriptor to
  its table and the byte 0x30 at `0x45b845`. Length is one and owner is zero.
  The same downstream call to `0x1463d00` can instead receive an allocation
  copied into an exact Vec and passed through `0x161cc70`. Thus nonempty
  alone does not imply an owned allocation.
* `split_to` at `0x161c9d0` and `split_off` at `0x161cb20` test index equal
  to length before index zero. At equality the former moves the old
  descriptor out and installs a static empty value. The latter returns
  static empty and keeps the descriptor. Index zero with positive length
  reverses these choices. Interior splits call slot zero, then adjust the
  pointers and lengths. `0x179d460` calls both methods at +0x6a and +0x9a
  and releases their returned values at +0x84 and +0xb4. This and the
  static literal are witnesses elsewhere in the ELF. They do not establish
  a flow to any of these 92 PCs.

For the [archive visitor](../RE-009-i3910-archive-receivers/) at
`0x18be2a0`, borrowed raw bytes are copied. Successful array and hex
decoding likewise produce exact lengths on the checked paths. An untouched
result has only the first three table choices above. A clone of this result
has only the two drop choices `0x161bce0` and `0x161bc50`. The positive
clone case has only the latter. Allowing any sequence of moves, successful
clones and these two splits adds the shared table to the three original
choices. This follows by closure of the transition rules, assuming valid
indices, capacities and ownership throughout. Arbitrary replacement,
other formats or a custom owner need separate proofs.

## Path evidence

### Accepted blocks and ommers

The converter `0x176cc20` moves the vector from wire +0x338 to block
+0x348. The count becomes block +0x358. In `0x41d5d90` the block at
rsp+0xd0 contains the body at rsp+0x400. The compare at +0x18b tests
[rsp+0x428] against zero. The +0x194 nonzero branch goes to +0x1f5
and cannot reach the success copy of 0x378 bytes at +0x2df. On the
checked path no intervening write changes that count. Rejection instead
can release a nonempty body via `0x4231a30` at +0x230 or from cleanup
at +0x311. This explains why a branch observed on the checked input
cannot eliminate a function from the global dispatch set.

All twenty matched body functions use `*(body+0x20) + 0x300*j` as the
header base with count at body+0x28. The ordinary release at +0x8c
uses the table at header+0x40. The ommer builder at `0x2685d50+0xc3`
calls the same header decoder `0x1a9ef20`, then copies that field into
the appended 0x300-byte element. The body loop advances the next cursor
and decrements before the protected call. The LSDA covers its three
bytes and lands at +0xef. Removing this edge disconnects the +0x11f
release. Its count check also requires another initialized element.

For static tables the drop immediately returns. For the four nonstatic
tables the replay removes only the invalid capacity and arithmetic
branches and the assumed impossible unwind edges. The remaining external
release exits resolve to `0x635de30` (`_rjem_sdallocx`). The exclusion
requires valid allocation bounds, nonnegative representable capacity,
no offset plus length overflow, correct shared ownership and a C
deallocator that does not unwind. A custom earlier release could still
reach +0x11f. Such a prior element may have a different origin from j.

The ordinary sequence and installed-map cleanups of `0x1968f20` at
+0x267e and +0x2877 preserve the tested count into `0x188f050`.
Its +0xe6e call would need the contradictory old map tag identified in
the archive packet. The conversion cleanup edge from `0x176cc20` to
`0x176bde0` likewise requires taking a branch against the constant tag
two. Each exclusion applies only to the given caller and guard.

### Header copies and exceptional edges

The replay checks the previous 84 producer FDEs and adds 90 reader
checks. The path through the sequence copy at `0x1968f20+0x150c`, then
+0x23cc, +0x2443 and +0x249f preserves the descriptor into rsp+0x270.
The +0x2506 cleanup passes rsp+0x230 to `0x18a49a0`. This supplies one
concrete offset chain. It does not cover all predecessors of every drop.

The prefixes and guards matter. `0x2a978d0` skips the block when the
tag is two. The recorded `0x41d5d90+0x329` edge to `0x4232010` is an
earlier cleanup. `0x2698000+0x4f8` calls `0x26b51d0` only via the
+0x3c8 growth call's unwind edge to +0x4ed. That row has an eight-byte
height before its 0x3e0-byte block. Existence of the cleanup metadata
does not establish that growth ever throws.

The projection at `0x231bc30` uses memmove to remove each height.
The empty entry and exhausted loop edges both leave rdi equal to r14.
At +0xba the difference is zero, so +0x104 bypasses the path to
`0x2781840` at +0x110 and +0x1cf. Both cursor and end are reset to 8
before the iterator cleanup `0x28262a0`. Other callers, including the
0x3e0-stride loop at `0x2827640`, remain separate.

### Signed input and receipt logs

Seven switches read an unsigned tag, branch above three and otherwise
index a signed displacement table. Each arm reaches exactly one of the
five PCs, including exceptional edges. The variant names assume a valid
five-variant value. The last machine guard also accepts larger tags.

| Tag | Compatible variant | Release offset | Table offset |
| --- | --- | --- | --- |
| 0 | Legacy | +0x38 | +0x20 |
| 1 | EIP-2930 | +0x210 | +0x30 |
| 2 | EIP-1559 | +0xd3 | +0x30 |
| 3 | EIP-4844 | +0x182 | +0x30 |
| >3 | EIP-7702 if 4 | +0x2c9 | +0x30 |

The successful converter `0x176d6c0` preserves the field in converting
0x130-byte rows to 0x150-byte rows. The replay follows the four words
through per-tag copies and checks the positions relative to output+0x10.
The collector at `0x176ef00` can release the initialized prefix through
`0x176feb0` and `0x176fa90`. The wire route through `0x17b6e60` and
`0x22dbf20` has five variant visitors calling the bytes decoder.

Both `0x3da4d20+0xab` and `0x5b4df60+0xab` use system rows at
`*(entry+8)+0x120*i`. They skip the absent-receipt sentinel 1<<63
at row+0xe0. The log base is `*(row+0xe8)+0x50*j`, with count at
row+0xf0, table at log+0x18 and owner at log+0x30. The nonhuman
branch through `0x267be20+0x12d → 0x1ba88a0 → 0x1af8db0 → 0x18be2a0`
and the two matching producer strides corroborate this interpretation.
The 46 direct visitor edges in `producer_edges` establish calls only.
For both signed data and logs the per-site target restriction requires
that the particular decoder result reaches that field without replacement.

## Reproduction and overlap

Run from the repository root with Python 3.12, Capstone 5.0.7 and
the pinned ELF at `artifacts/node/115/hl-node`. The recorded checks ran
locally against the tree at `d4566b0aaf3c228b9e6c77965a486df9ebc61e9d`.
[INPUTS.sha256](INPUTS.sha256) pins the specific evidence and helpers.
The original [generation log](offline.log) used `verify.py --write`.
The normal [replay](replay.log) rebuilds the evidence in memory and
compares the canonical bytes, including 519 visited FDE hashes, with
[records.json](records.json).

```sh
p=research/work-items/RE-009-i3910-bytes35
sha256sum -c "$p/INPUTS.sha256"
python3 -B "$p/verify.py"
python3 -B "$p/crosscheck.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The 17 negative checks include swapped tags, incorrect owner offsets,
a false unconditional target, missing unwind guards, a reversed admission
branch, an out-of-bounds split and an incorrect promotion. The separate
[overlap check](overlap.log) rejects four mutations of the receiver,
returned clone, static population or generated clone text.

The 92 PCs are disjoint from the four direct archive and nine EVM
receiver PCs considered by the earlier packets. All 92 also appear in
the later [102-site table study](../RE-009-i3910-bytes-vtables/).
[crosscheck.py](crosscheck.py) compares the instruction identities,
all 60 table and clone transitions and the 58 possible clone-result
drops under that study's assumptions. Its 56 statics include the
canonical table and all 55 [static clone copies](../RE-009-i3910-static41/),
including the 46 previously partial placements. Those are overlapping
measurements. This packet adds the particular layout, origin and path
constraints, with no additional closed calls or functions.

The analysis assumes valid Rust data, matching calling conventions,
ordinary disjoint moves and the checked effects of the called routines.
It does not test execution, enumerate every writer or prove that any
particular exceptional path occurs on the network.
