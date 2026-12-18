# RE-001 #3906 — two cleanup calls in L1Map insert at 0x2dbe480

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 8aa2512a1f. One relocation-qualified FDE. No gate change.

Can two different cleanup addresses in a single insert arise from ordinary
Rust drop glue for the same type? The
[earlier insert probe](../RE-001-node115-foundation-l1map-insert-calls/README.md)
observed just one symbol for both, despite matching the non-relocation bytes.
Instantiating the occupied replacement in a separate rlib supplies two
independent drop symbols. Both bodies match their respective target FDEs
outside one call each. The target calls converge at the same address.

## Reproduction

From the repository root on Linux x86-64, in fresh directories, with rustc
1.95.0, GNU readelf and objdump, Python, capstone and pyelftools. The probe
uses std and a local rlib. No package resolution. No execution of any output.
The link drives ThinLTO with unresolved allocator imports tolerated. Only
post-ThinLTO relocatable object code is compared. Exact flags in build.sh,
versions, input hashes and comparison output in offline.log.

```sh
p=research/work-items/RE-001-foundation-insert-2dbe480
bash "$p/build.sh" work/ins1
bash "$p/build.sh" work/ins2
python3 "$p/census.py" work/ins1 work/ins2 > work/ins.log
cmp work/ins.log "$p/offline.log"
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
for pair in '0x2dbe480 0x2dbe641' '0x28cf81c 0x28cf845' '0x2476150 0x24761db' '0x243a880 0x243a90b' '0x2444c50 0x2444f92'; do
  set -- $pair
  objdump -d -Mintel --start-address="$1" --stop-address="$2" artifacts/node/115/hl-node
done
```

For regeneration append `--write` to the census and registration commands
in turn, then run `make catalogue`. Registration uses register_census_delta
and moves this one window to fp-foundation. The verifier adapts the MIT
entry and range probes at 2dba5e0 and 2dbda10, including the former's
allocator model, plus the RE-008-node115-l1map-entry-layouts call scan.

## Observations and interpretation

All addresses are ELF VAs. The only direct rel32 call found is at 0x28cf82e
in the FDE starting at 0x28cd7a0. The caller passes zero in edx and a pointer
in rcx. It tests the returned qword and, if nonzero, calls 0x2476150 with
the payload at +8. No indirect caller census.

* The callee at [0x2dbe480, 0x2dbe641) obtains the entry from 0x2db40b0.
  Tag 1 selects replacement. A non-null node uses offset 96 + index × 24.
  The null case indexes a wrapped deque with row stride 32 and offset 8.
  At 0x2dbe569 the old 24 bytes go to the output at +8 and the incoming
  24 bytes replace them. Tag 1 accompanies the old value.
* The vacant paths call 0x26d7e10 or 0x24bf670 and return tag 0. Both
  bounds failures reference the same 20 bytes at 0x5ee15f and Location at
  0x642faf0. Its RELATIVE pointer identifies base/src/l1_map/entry.rs
  at 64:17. Both compiled Locations and messages agree in content.
* Cleanup paths call 0x2476150 and 0x243a880 respectively at 0x2dbe61b
  and 0x2dbe62e with the original value pointer. The two 139-byte loops
  call 0x2444c50 at +0x76. The latter reads a node count at +0x62 and
  frees blocks of 0x68 or 0xc8 bytes. These fit a B-tree with 8 bytes of
  payload per slot. The Rust model uses u64 and BTreeSet<u64>. Element
  identity, signedness and original crate boundaries remain unknown.

## Comparison and gaps

The build specializes the two insert signatures from the MIT insert-calls
probe without changing their bodies. The views rlib owns occupied replacement.
The downstream crate owns map insertion. ThinLTO inlines replacement
while retaining distinct BTreeMap drop instances. The front/back iterator
users in drain.rs keep the traversal out of line. Taking plain iterator
method pointers instead in exploration produced 472 bytes against 449.

One of one complete target and source extents agrees outside 14 four-byte
RELA fields (addend -4). Zero whole raw matches. 393/449 bytes raw equal
and 393/393 equal outside the fields. No placement. census.json and
offline.log bind every field, symbol and target. The verifier rejects a
single destination for both drops, short/extended ranges and all 449
one-byte low-bit flips. The LSDA bytes match. CFI matches excluding the
personality pointer, CIE distance, PC, LSDA pointer and trailing padding.
Personality resolution and whole-ELF unwind equivalence remain open.

No helper or twin credit. Entry (934 bytes, already registered) and tree
insertion (327) agree outside their own fields. Their deeper calls remain
open. The deque helper differs at 288 versus 289 bytes. Both drops match
outside +0x77 but their compiled dying_next instances have 850 bytes
against 834 at the shared target. Linked identity, data placement, vtables,
and original source types remain open. Next test the same split for the
20-byte key insert candidate at 0x2dbf410.
