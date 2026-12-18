# RE-004 #3913 — What holds a batch of fee tier changes?

Component fees, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c983beceb2fdbaa5e8875d27513d53316baf17b1. This extends the
call path in RE-004-node115-fee-tier-selection-115 and resolves the
0x567a600 similarity lead in RE-002-node115-alloc-similarity-inventory.
One new rust-alloc window, zero new first-party windows. No gate request.

## Evidence

Addresses are ELF virtual addresses. The verifier reads the actual FDE
bounds and requires complete Capstone decoding of the two bridge bodies
and their direct callers. It checks all 15 FDEs found by scanning .text
for E8 references to 0x567a600. Each bridge has five such callers in
common with the destructor, including the outer collectors at 0x5b33d50
and 0x5b33240 respectively. The scan does not find indirect callers.

The bridges at 0x5b359e0..0x5b35f76 and 0x5b3cdf0..0x5b3d386 have 314
instructions apiece. They agree outside 21 four-byte rel32 or RIP
displacements. Resolving those operands leaves two different targets
at +0x163 (0x54c2af0 vs 0x54c4510) and +0x3e4 (0x59ef310 vs 0x59eec50).
This comparison between target copies earns no build credit.

* 0x5b35a1d skips an empty slice. The loop advances 96 bytes, takes
  a pointer to +8 and copies 20 bytes at +72. The extra dereference at
  0x5b35a3e precedes the capture loads at 0x5b35b16. The model borrows
  its filter closure. Field names and opaque pointees are hypotheses.
* The selector at 0x5b35b43 returns three words on the stack. Zero
  length at 0x5b35b60 skips insertion. Zero capacity then skips the
  free, otherwise 0x5b35bc5 computes 152 times capacity. With nonzero
  length the overflow branch after negating capacity skips the high-bit
  sentinel. No claim that a valid Vec can hit this sentinel.
* 0x5b35b8e tests length against capacity before growth through
  0x64e4d10. 0x5b35a88..0x5b35ab5 writes the key and three words
  at +24, +32, +40 of a 48-byte row. A nonempty batch gets a 40-byte
  node at 0x5b35c46. The two link words start at +24 and +32.
* Cleanup at 0x5b35f3e, 0x5b35f53 and 0x5b35f5d calls the folder,
  node and list destructors. The list loop independently repeats the
  48-byte stride at 0x567a6a0, 152-byte scale at 0x567a6b5 and
  40-byte node free at 0x567a630. Together these support
  `LinkedList<Vec<(Key, Vec<Change>)>>` as a compatible layout.

## Capture order

The model follows the rolling-total and optional supply roles inferred
in RE-004-node115-fee-tier-selection-115. captures.py checks the load and
store chain for the nonsplitting path. At 0x54c7e21 and 0x54c7e31, the
driver takes separate pointers to stack offsets 0x98 and 0xa0. They
occupy +16 and +24 in the closure. The collector copies the reference
at 0x5b33d87, takes the address of that copy and pushes it as the second
stack argument. The bridge loads through it at 0x5b35a36 and 0x5b35a3e.

The driver and selector are held fixed while substituting the single-CGU
object's capture loads for the bridge loads. Both paths give date in ecx,
rolling total in r8, supply tag in r9 and supply payload in the first
stack word. The selector reads the payload at +0x330 after its prologue
and tests the saved tag against one at 0x54c3773. Three displacement
changes in the target slice and two in the object slice are rejected.
This is a selected static data-flow check. It assumes the date, tag and
payload stack slots on entry to that slice and excludes intervening
control flow, worker scheduling and the live values of the captures.

## Implementation and comparison

The compile-only bridge.rs uses the locked vendored dependencies of
RE-002-node115-rayon-bridge-jobs, including rayon 1.10.0, rayon-core
1.12.1, crossbeam-deque 0.8.5 and its jemalloc ABI adapter. The external
Rust selector remains unresolved. No object is linked to captured code.
Two target directories, rustc 1.95.0 (59807616e, LLVM 22.1.2), edition
2021, -O, overflow checks, 16 CGUs and default local LTO. Full raw
bodies, rejected bridge variants, ELF operands and frames are in census.json.

| Complete FDE | Raw equal | Result |
| --- | ---: | --- |
| 0x567a600..0x567a701 | 254/257 | LinkedList drop, new dependency comparison |
| 0x5b12d90..0x5b12e13 | 125/131 | folder cleanup, previously registered |
| 0x562afb0..0x562b033 | 125/131 | node cleanup, previously registered |
| 0x5962540..0x59625a4 | 95/100 | grow_one, previously registered |
| 0x2e4ba50..0x2e4bb51 | 253/257 | second list drop, excluded |

All five agree after binding only emitted four-byte relocations with
addend -4. List drop +30 is GOTPCREL for _rjem_je_sdallocx through
0x64df4a0 RELATIVE to 0x635de30. The two 131-byte bodies have the
same operands at +32 and +117, so code alone cannot distinguish them.
Growth +54 is PLT32 to 0x5963650 and +96 GOTPCREL via 0x64df498 to
0x141e264. The verifier requires equality after placement, checks the
24-byte CIE and FDE program excluding CIE pointer and initial PC, and
rejects a low-bit flip at every byte including the displacement fields.
Reducing Change by one u64 keeps the 257-byte extent but changes offsets
182 through 195, lengthens both cleanup helpers to 132 and preserves
the outer growth code.

## Reproduce

Linux x86-64, Python 3.12.3 and Capstone 5.0.7. Run at repository root.
Only local builds and static reads. Use `--write` on census.py to refresh
the stored comparisons.

```sh
p=research/work-items/RE-004-fees-tier-bridge
bash "$p/build.sh"
python3 "$p/census.py" | diff -u "$p/offline.log" -
python3 "$p/captures.py" | diff -u "$p/captures.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

The bridge build gives 1,529 bytes with one CGU and 705 with 16 against
1,430. The latter calls out to MapFolder and ListVecFolder. Neither
body qualifies. Selector logic, worker bodies, allocator internals,
indirect references, LSDA, data, vtables and whole-ELF placement remain
outside this comparison. Next isolate in_worker in a separate codegen
unit while retaining the inline leaf loop and borrowed captures.
