# RE-011 #3922 · Placing the profiled sender lookup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This MIT packet extends the
[paired sender reconstruction](../RE-011-node115-i3922-step2-b/).
The earlier unlinked object agrees on 1,766 of 1,950 bytes. Its
46 compiler relocations account for every other byte. This comparison
rebuilds the complete function and tests the bindings while denying
access to the target function, its frame and its exception table.

| File-backed region | ELF VAs, exclusive end | Result |
|---|---|---|
| Profiled read | 0x2a35640..0x2a35dde | 1,950/1,950 after placement |
| Language-specific data area (LSDA) | 0x251af8..0x251b44 | 76/76 unmodified compiler bytes |

## Placement evidence

[verify.py](verify.py) invokes the hash-pinned paired build on a fresh
temporary workspace twice. The paired driver uses the local vendored
parking_lot dependency, Rust 1.95.0 ThinLTO, one Cargo job and an
object collector. It builds the independent test program separately.
Only the compiler function and complete compiler exception table
contribute payload bytes.

* The dispatcher calls the builder at 0x2a0bdc8. The builder enters
  the lock scope at 0x232e36d. Both 0x29ba44a and 0x29babee call the
  reader at 0x2a35640. The paired evidence links the request to
  `system_txs_by_block` and evm_rpc/src/evm_store.rs. This is the
  basis for proposing EVM RPC attribution. An inlined asset accessor
  supplies the spot metadata diagnostic.
* The lookup's sibling at 0x2a42560 supplies established helper bindings,
  constant addresses and GOT slots. Other witnesses include the unique
  spot metadata Location, the unwrap helper slot, and both already
  compared vtables. The witness reader narrows each external function
  access to its indexed PC, extent and code. Every requested interval
  is recorded with its digest. Reads overlapping the two proposed bodies
  or the lookup frame at 0x116c768..0x116c7bc fail.
* For each of 23 PC32, 10 PLT32 and 13 GOTPCREL fields the script writes
  the signed four-byte value S + A − P into the fresh object. P is the
  address of the field, A is the actual compiler addend and S selects
  the symbol or GOT slot. The independent calculation must match the
  paired decoder's instruction and operand checks. No symbol offset
  is inferred by reversing a displacement in the reader.
* The unwind search index places the selected frame between 0x116c714
  and 0x116c7bc. The preceding frame points to a table at 0x251ab0.
  Its one-byte type offset gives a base of 68 bytes from the start.
  The action, empty filter list and alignment occupy the end of the
  72-byte section. The next frame gives 0x251b44. Subtracting the size
  of the complete Rust exception section from that address yields
  0x251af8, the same start predicted from below. The compiler section
  has no relocations.

The first comparison with the held-out bytes uses the two complete
outputs without masks. Only after placement does the verifier recheck
the target frame, all 11 call-site intervals, the historical unlinked
comparison and all its controls. The original row is preserved as
`prior_candidate` regardless of its registration status. Only one
code interval can count. No diagnostic, vtable, frame, helper,
caller or rejected alternate receives credit.

## Evidence and replay

The non-UI change consists of [the linker](verify.py), its
[raw inputs and comparisons](records.json), the resulting
[code followed by exception data](placed.bin) and two
[proposed rows](candidates.json). The [offline log](offline.log)
contains the two fresh builds and test results. From the repository
root use the same prerequisites as the paired packet, including
Python 3.14.10, Capstone 5.0.7, Cargo and rustc 1.95.0.

```sh
set -eu
p=research/work-items/RE-011-node115-i3922-lookup-placements
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff -u "$p/offline.log" -
```

The original generation added `--record`. Normal replay compares
the retained files and runs the 204 synthetic Rust cases, 52 historical
negative comparisons and six interpreter mutations. The mutable-buffer
control still leaves 40 differences after placement. Additional checks
reject each shifted binding, a one-bit change at each object and table
byte, and changes to three independent adjacent placement witnesses.

This evidence covers a reference placement using the paired model
and externally assigned helpers. It leaves exclusive ownership,
contention, actual instrumentation and the builder unresolved.
No captured executable, live transaction or network was used.
No registry edit or milestone change is implied.
