# RE-010 #3924 · Vacant insertion in register_validator

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 9acb202e982ee65cee82399439ac4a9204af4cfa.
One full FDE at ELF VA [0x3f1a200, 0x3f1a2d5). The dispatch scope packet
lists it as private to the central register_validator handler. The operation
itself is generic map insertion. We assign the window to foundation alongside
the occupied accessor at 0x3f1a830, with no second count for dispatch.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 (59807616e, LLVM 22.1.2). Only the standard
library is needed. No link of the comparison objects, network or node execution.

```sh
p=research/work-items/RE-010-node115-validator-vacant
mkdir -p work/validator-vacant
python3 -B "$p/census.py"
rustc +1.95.0 --edition=2021 --test "$p/entry.rs" -o work/validator-vacant/test
work/validator-vacant/test
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier builds entry.rs in two fresh directories with
`--edition=2021 -O -Coverflow-checks=yes --crate-type=lib -Ccodegen-units=16 -Clto=off --emit=obj`.
It compares the symbol, original section bytes, relocations and frame.
census.json retains both body hashes, source hash, target hex, frame
records, compiler version, calls and selected caller/callee instruction bytes.
bodies.bin contains the unplaced rustc section. See offline.log for replay.

## Observations

* Central wrapper 0x2c06da0+0x31c calls through 0x64e7868. The ELF
  RELATIVE addend gives handler 0x36c8a10. At +0x826 that handler calls
  0x3cc8af0 with output at rsp+0x230. A nonzero first byte branches to the
  return of tag 0x97. The zero arm uses the slot at rsp+0x238.
* The zero arm calls 0x39013b0 with EDX=1, then 0x3bcbde0. It combines
  the latter's 32 bytes with two 20-byte copies into rsp+0x40..+0x87.
  At +0x915 (0x36c9325) the arguments to 0x3f1a200 are the output at
  rsp+0x300, the slot, and this 72-byte value. At +0x922 the caller consumes
  the result with 0x3f1a830 and then selects success tag 0x1a2.
* The slot's first word selects the representation. A nonzero word leads
  to a 64-byte copy and call at +0x49 to 0x3705490, forwarding the value
  in RDX. Zero takes the deque and index from +8 and +16, combines the
  32-byte key at +24 with the value, and calls 0x454d120 at +0xad.
  The latter rejects index greater than length, moves either side via
  0x457be90 and uses stride 104. Its error cleanup calls 0x45367e0.
* Both paths converge at +0xb9 for a 32-byte result. The next accessor
  uses a 72-byte tree value stride and base +0x168, or a 104-byte ring
  stride and +32 value offset. The two original call fields start at
  +0x4a and +0xae. Their rustc R_X86_64_PLT32 records have addend -4 and
  resolve by name to emitted VacantEntry::insert_entry and
  VecDeque::insert_mut definitions. The target displacements are checked
  separately against the two callee FDEs.

## Interpretation and controls

The independent Rust model follows the two representations in
RE-001-node115-foundation-l1map-entry-wave2. The inner address to u64
map follows the comparison of 0x3bcbde0 in RE-008-node115-staking-identity-batch-25.
Names, exact types, ownership of the two 20-byte fields and the newtype
around the returned entry remain hypotheses. Removing that wrapper allows
a direct tree return into the caller's buffer and produces 194 bytes.
Reproduce this unregistered control with the same flags above or run

```sh
sed -e 's/ -> Occupied {/ -> Stored {/' -e 's/    Occupied(match slot {/    match slot {/' \
    -e 's/^    })$/    }/' "$p/entry.rs" >work/validator-vacant/entry.rs
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes --crate-type=lib -Ccodegen-units=16 \
    -Clto=off --emit=obj --out-dir work/validator-vacant work/validator-vacant/entry.rs
nm -S work/validator-vacant/entry*.o | grep ' T .*5store'
```

206/213 bytes agree raw and 205/205 agree outside the two four-byte
call fields. Changing bit zero at each of the 213 target positions in
turn fails comparison, including redirects inside both fields.
CIE and CFA bytes agree without trimming. Both lack a personality and
LSDA. Mutating each of CIE and CFA is detected. Rust tests cover the
observed sizes, empty, front, middle and end insertions, past-end panic,
and a tree split. These tests exercise the model only.

No other text operands, static data or vtables are referenced by this
body. Callees already have separate windows. Their complete integration,
the handler's other branches, link placement and whole-ELF identity remain
open. No gate change. Next compare the central handler around its
0x3cc8af0 lookup and the occupied 0x97 path.
