# RE-009 #3910 · How does an archive scan discard the heights?

Storage, Linux x86-64 node #115, ELF virtual addresses. Base 44a95d9844.
Target artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
One relocation-qualified rust-alloc window, no gate change.

## Evidence

At 0x269848a the [scan](../RE-009-node115-archive-admission/) prepares
base, current pointer, capacity and end at stack+0xb0. At 0x26984c4 it
passes this iterator in RSI and a result pointer in RDI. The callee
0x231bc30..0x231be32 has FDE 0x10f67e0. [census.json](census.json)
records the caller bytes, edges, full object text, target hash, unwind
records and all operand bindings. The verifier reads the target directly.

* 0x231bc90 advances the source by 1000 and memmoves 992 bytes from
  source+8 into the next destination at stride 992. The first copy
  can overlap. The empty path at 0x231bcbe skips the loop.
* The capacity calculation multiplies by 1000, shifts right five and
  takes the high half of an unsigned multiply by 0x842108421084211.
  This agrees with floor(capacity × 1000 / 992) in the recorded cases,
  including zero and the largest capacity bounded by isize::MAX.
  Capacities 123, 124 and 125 leave 984, zero and eight excess bytes.
  The test at 0x231bd64 skips shrinking for zero or an exact fit.
  0x231bd98 requests the reduced byte count, with null reaching
  0x231bdda. This is static arithmetic, without allocation or I/O.
* The success path at 0x231bdb0 stores capacity, pointer and count.
  It calls 0x28262a0 with the emptied iterator. Cleanup at 0x231be12
  passes the output guard at stack+0x20 to 0x2304b90. The scan and
  stride support interpreting the skipped word as the height.

## Implementation and comparison

[project.rs](project.rs) specializes Vec collection for a mapped,
owning iterator. The closure selects the second tuple field. Coercing
the collector to a function pointer preserves its call boundary.
Calling the same generic directly produces 498 bytes. The previous
archive-admission candidate matched 350/514 raw. Two clean builds now
agree on 470/514 raw and 466/466 outside twelve four-byte RELA fields.
The sole full-length masked FDE hit is 0x231bc30. The projection
specializes standard allocation code, so it receives dependency credit.

All addends are −4. PLT32 fields at +111 and +1d0 (hex) call the row
drop, +194 and +1f0 the iterator, +1e8 the guard and +1f8 the unwind
stub. GOTPCREL fields at +53, +159, +170, +1b4, +1db and +1fe reference
memmove, sdallocx, realloc, allocation failure and two cleanup panics.
Placement uses the observed destinations and reproduces all 514 bytes.
The CFI and 52 LSDA bytes at 0x20eefc agree. The CIE at 0x103d604
matches outside its personality reference to 0x64efa28 → 0x5cad7b0.

The registered iterator and guard reproduce independently at 170/194
and 170/190 raw, both exact outside six fields each, with matching CFI
and 28 LSDA bytes each. Neither receives new credit. The same object
symbol for row destruction would have to resolve to two different
functions. The projection and iterator call [0x2781840](../RE-009-i3910-archive-range-drop/),
while the guard calls [0x230e6e0](../RE-011-evm-archive-row-drop-230e6e0/).
The model emits 238 bytes versus 696 and 555. Both common bindings
fail. The verifier rejects a shifted start, truncation, one flip at
each byte, each displacement shifted by one and three wrong callees.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, LLVM
22.1.2, Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7. [build.sh](build.sh)
uses the locked offline RE-011 block harness, transaction and row
models and tikv-jemallocator 0.6.0. The final object uses optimization
level 3, overflow checks and one codegen unit. Only static comparison
runs. [offline.log](offline.log) is the expected output.

```sh
set -eu
p=research/work-items/RE-009-i3910-archive-projection
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in a b; do
    bash "$p/build.sh" "work/projection92$i"
    python3 -B "$p/census.py" "work/projection92$i" >"work/projection92$i.log"
    cmp "$p/offline.log" "work/projection92$i.log"
done
```

Initial capture used --write, then --register and make catalogue.
No vtable operand occurs in the projection. External runtime bodies,
the row's header vtable, exact type identities, joint linkage and
whole-component coverage remain open. Next test whether separate
input and output row monomorphizations can reproduce both drops in
a single build.
