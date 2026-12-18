# RE-001 #3929 · Shared RPC error clone

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b0fcf50a4a. Foundation allocation, vendored-crates.
Which type and method explain the unattributed 369-byte S3 FDE
[0x5bddb30,0x5bddca1)? All addresses are ELF VAs.

## Observations

The [static replay](replay.py) finds the same target at two RELATIVE
slots, 0x64bec40 and 0x6409510. Subtracting 88 yields tables at
0x64bebe8 and 0x64094b8. Both encode size 56 and alignment 8. Both
link at +40 to a display table sharing the destructor and Display
entry. See [records](records.json) for all ten relocated slots in order.

* At +24 the two Debug functions 0x5bd7cf0 and 0x16bfe00 each address
  the strings ErrorObject, code, message and data. The probe reproduces
  all 210 bytes outside ten relocation fields in each. See the earlier
  [formatter evidence](../RE-002-node115-hashbrown-diagnostic-tables/).
* At +56 the two type ID readers 0x5bd7ae0 and 0x16bb5d0 load from
  0x4526c0. The target bytes are 67ca9ee6b1fdc2c5df25dc7b1896b99d.
  This build yields 31ce5eb007227292d1fa334c7552dc96. That discrepancy
  is open. The type inference relies on the field names, matching
  destructor pair, method body and table layout.
* The method copies the code from +48. It checks the capacity niche
  at +24 before allocating and copying an owned message. Data tag 2
  skips the second copy, 0 borrows and 1 clones the boxed data.
  Owned empty buffers use pointer 1. Failure during the second copy
  reaches the first buffer's cleanup at 0x5bddc70. Compare the
  [constructor](../RE-001-node115-jsonrpc-raw-value/).
* The [REVM converter](../RE-001-node115-revm-tx-conversion/) loads
  0x64bebe8 at 0x5bd784a. It stores the object pointer at +8, the
  table at +16 and tag 37 at +0. The second producer at 0x16c04e1
  loads 0x64094b8 and stores the same pair after writing byte tag 36.
* Calls at 0x5bdc34a and 0x5bdd324 use [r12+88] and then load [r12].
  The [transaction adapter](../RE-001-node115-reth-rpc-errors/)
  dispatches this way for tag 37. These sites are compatible with the
  two tables. Which table actually flows to either call remains open.

## Comparison

The independent [Rust probe](clone_rpc.rs) adds one method to
std::error::Error and implements it by cloning jsonrpsee-types 0.26.1
ErrorObjectOwned. The compiler emits this method at +88. The name and
defining trait are hypotheses. The target could use a different wrapper
or release. The inference is dependency code, consistent with the
adjacent reth-style RPC converters.

Two codegen units produce 369 bytes, 343 directly equal and 333/333
equal outside nine four-byte object fields. Three units gave 387 bytes
and four gave 401. The [unlinked bodies](objects.bin) preserve the
method followed by two comparisons of the same compiler destructor.
Each destructor has 66/66 matching bytes outside two fields against
its own 74-byte FDE (0x5bd79f0 and 0x16ba050). The destructor targets
already have windows. Only 0x5bddb30 is registered here, once.

GOTPCREL and PLT32 operands have addend -4. Each displacement is checked
against its destination, with RELATIVE addends for allocator and error
slots, a dynamic symbol for memcpy and a fixed unwind PLT target.
The clone LSDA matches all 24 bytes. The [log](offline.log) records
rejection of an opcode change and a truncation for each comparison,
13 redirected displacements, one LSDA change and eight table changes.

## Reproduce

From the repository root with Linux x86-64, Python 3.12.3, pyelftools
0.33, Capstone 5.0.7 and cached dependencies. [Build](build.sh) uses
the existing [lock](../RE-002-i3929-jsonrpsee-itoa-census/harness/Cargo.lock)
with serde_json/std and tikv-jemallocator 0.6.0. Rustc +1.95.0 -O,
overflow checks, ThinLTO, two units, saved objects, no-op linker.
The two build directories may reuse dependencies from the constructor.
No captured binary or probe execution.

```sh
p=research/work-items/RE-001-node115-jsonrpc-error-clone
for d in work/i7a work/i7b; do
  python3 -B "$p/replay.py" --check "$d" > "$d.clone"
  diff -u "$p/offline.log" "$d.clone"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial capture used --record work/i7a then --register work/i7b. The
replay compares the two output sets exactly. No gate requested.
Display internals, other vtable entries, remaining Debug references,
indirect call reachability, allocator internals, full unwind and link
identity remain open. Next trace the tag 36 producer to its consumer.
