# RE-002 #3929 — tap and the journal's 300-bit allocation

Foundation, vendored-crates. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Checkout and reference revision `2dcdda41af4ee4f4c55ef76c163a98081b025f36`.
All addresses are original ELF VAs. The question is which units the
capacity pipeline produces and which units the journal cleanup consumes.

## Finding

The journal stores **five 64-bit elements** at offset +0xa8. Its adjacent
length word at +0xa0 is 2400, encoding 300 live bits. The release path
uses capacity to recover the 40-byte allocation. This independently
checks the units across construction and destruction.

* The main context at 0x5be7910 passes rsp+0x2e0 to both 0x5be65f0
  (call 0x5be798b) and 0x5be7360 (cleanup call 0x5be7dd1).
  The names follow the Wave 4 JournalInner::new symbol and prior
  RE-001-node115-revm-main-context and RE-001-node115-revm-journal-cleanup
  attributions. The same stack address is visible in both direct edges.
* At 0x5be6756 the request is 40 bytes via slot 0x64df480. A null result
  branches to the (8, 40) error arguments. The temporary at rsp+0x18
  starts as (pointer, 0, 5). The capacity check computes head =
  (pointer * 8) & 56 and available = 320 - head. Comparing head against
  21 with unsigned jae implements 300 > available. The error block takes
  references to 300 and available, the capacity diagnostic and a RELATIVE
  location at 0x64bfac0 resolving to bitvec/src/vec/api.rs line 447 column 3.
  All eight low pointer tags were checked algebraically. An eight-byte
  aligned allocation has tag zero. No runtime failure is inferred.
* At 0x5be67b8 length becomes 0x960. Stores clear 16 + 16 + 8 bytes at
  the aligned base, including the 20 spare bits. The temporary moves
  through rsp to output +0x98 (pointer and length) and +0xa8 (capacity)
  at 0x5be684f..0x5be6866. The disjoint cleanup at 0x5be7447 masks off
  three pointer bits. Length word > 7 bypasses the empty sentinel check.
  For nonzero capacity the call at 0x5be7489 receives the aligned pointer,
  capacity shifted left three and zero in edx.

## Source interpretation and limits

Under `src/node115-db/vendor`, MIT tap-1.0.1/src/pipe.rs implements
Pipe::pipe as an always-inline application of the supplied function.
bitvec-1.1.1/src/vec.rs repeat calls with_capacity before set_len and fill.
In vec/api.rs lines 103–111 the three Pipe stages calculate element count
(mem.rs rounds up), allocate a Vec and wrap it in ManuallyDrop. For
64-bit elements this predicts ceil(300/64) = 5. ptr/span.rs reserves three
length bits for the head. The node's stores, assertion and release agree
with this interpretation. There is no distinct Pipe call in this sequence.
Direct nesting could yield the same code. The choice of integer type,
exact bitvec release, tap inclusion and tap version in #115 remain open.
The prior bitvec proof favors earlier source coordinates at other sites.
The checkout's tap dependency requirement is major version 1.

The Wave 4 archived rebuild provides a comparison baseline. Both body
hashes are checked and raw differences recomputed from bodies.bin and the
ELF. Of 1,168 bytes, 1,056 agree and 112 differ within 144 recorded
relocation bytes. No bytes are masked in that count. Only the listed
bindings were followed. Other relocations, helper internals, full unwind
behavior and whole-ELF equivalence remain open. No new build, implementation,
coverage credit or gate change. A next discriminator would be a retained
tap-specific source location or authenticated target lock.

## Evidence

Change types: non-ui

Test results: Two identical offline runs on macOS arm64 with Python 3.12,
Capstone 5.0.7 (x86-64 Intel syntax) and pyelftools 0.33. Three FDE spans
decoded completely. In-memory mutations changing capacity 5 to 4, release
shift 3 to 2 and the diagnostic displacement each failed the corresponding
semantic or binding check independently of the file hash. The shared
doctor and verify logs were reviewed. No captured executable was run.

Replay from the repository root with the existing Wave 4 packet present.

```sh
D=research/work-items/RE-002-node115-local23-tap-proof
python3 -B "$D/verify.py" >work/recheck
diff -u "$D/offline.log" work/recheck
(cd "$D" && shasum -a 256 -c MANIFEST.sha256)
```
