# RE-011 #3918 | Cloning the two EVM block vectors

Component evm. Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 01977902f9 plus RE-011-evm-pretty-4212780. Which arrays does
0x430aad0 copy before the Reth115 conversion, and how are they cloned?

## Evidence

ELF VAs with exclusive ends. The pretty JSON and MessagePack writers
call 0x430aad0 at 0x42127a2 and 0x4212b6d. Inside that function the
calls at 0x430b0e2 and 0x430b0f3 take the addresses of vectors at
+0x330 and +0x348 respectively. The verifier decodes the selected call
sites from their enclosing FDE starts. No exhaustive xref claim.

| Input and inferred element | Complete FDE | Raw equal | Outside RELA | LSDA bytes |
|---|---|---|---|---|
| +0x330 signed transaction | 0x3da0cd0..0x3da202c | 4665/4956 | 4660/4660 | 256 |
| +0x348 ommer header | 0x3da2320..0x3da2bd2 | 2194/2226 | 2194/2194 | 40 |
| Existing header vector cleanup | 0x3d95260..0x3d95330 | 192/208 | 192/192 | 28 |

The signed vector checks length against 0x61861861861861 for a
336-byte stride. The five signed offsets at 0x7be2dc lead to Legacy
0x3da0f04, Eip2930 0x3da1657, Eip1559 0x3da1061, Eip4844 0x3da12df
and Eip7702 0x3da0f1d in tag order. All five table relocations name
the clone's text section and resolve to those labels after subtracting
the entry offset from the addend. The four non-Legacy arms call
0x3da08c0 for access lists. The 7702 arm copies 136 bytes per
authorization at 0x3da1037. Five calls reach OnceLock initialization
at 0x4350673. Both panic messages and both Locations, including the
paths to once_lock.rs and futex.rs, match the object.

The second vector checks length against 0x2aaaaaaaaaaaaa, advances by
768 at 0x3da281e, copies 256 bytes from header+0x100 at 0x3da291a
and calls the first vtable entry at 0x3da2978. The model interprets
these as logs bloom and extra_data clone. On unwind 0x3da2bbf calls
the vector destructor before _Unwind_Resume. The existing registration
for 0x3d95260 remains the only count for this destructor.

## Implementation and comparison

probe.rs adapts the MIT layouts in RE-011-evm-tx-collect-1768fe0
and RE-011-evm-header-seq-18027b0. Rust derives Clone on the five
transaction payloads and a full header. The hash cache uses OnceLock.
A direct buffer field yielded 4959 bytes in a preliminary block probe
with AccessList::clone retained. A transparent owning Bytes wrapper
lets the signed vector match. The trimmed probe retains the vector
methods by address. build.sh uses the existing locked block harness
for tikv-jemallocator 0.6.0. Rust 1.95.0, opt-level 3, overflow checks,
16 codegen units, ThinLTO. No captured or compiled node code runs.

Two clean builds reproduce bodies.bin and census.json. The two new
rust-core dependency windows total 6859/7182 raw and 6854/6854 outside
82 disjoint four-byte PLT32, GOTPCREL or PC32 fields with addend -4.
Both are relocation-qualified. Neither is fully raw equal. Native hex,
object bytes, every field, target VA, masks, raw differences, table,
CFI and LSDA are retained. FDE range, augmentation length and CFI agree
excluding the initial PC, CIE and LSDA references. Each LSDA agrees
over the object table length. Eight direct signed-vector helpers
including 0x3d93750 and the header cleanup match modulo their own
object relocations. Helpers have existing registrations and earn no
new credit. Each main symbol maps to one destination and conversely.

## Reproduce

From the repository root, Linux x86-64, rustc 1.95.0, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33 with locked crates cached.

```sh
D=research/work-items/RE-011-evm-block-vectors-3da0cd0
W=$(mktemp -d work/evm-vectors.XXXXXX)
for i in one two; do
  bash "$D/build.sh" "$W/$i"
  python3 -B "$D/census.py" "$W/$i"
done
(cd "$D" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

For regeneration only, use census.py with --write, then
python3 -B "$D/register.py" and make catalogue. offline.log records
121 rejected target mutations per build, including all table slots,
call sites and LSDA starts, as well as extent, opcode and mask tests.
Swapping the clone and conversion slots in the vtable model changes
unmasked header code at unchanged extent and produces a 4961-byte
signed vector.

## Results and limitations

The two new rows count toward shared dependency coverage. The gate
and component denominator remain open. Imported memcpy and unwind
references are checked against the dynamic symbols. GOT slots for
allocation and panic routines resolve to the expected FDEs. Recursive
helper operands, indirect vtable implementations, cache behavior at
runtime, CIEs and final placement remain unverified. The parent at
0x430aad0 still needs its own match. A derived clone with a 768-byte
header and 48-byte OnceCell cache produced 1853/1975 bytes in a
separate probe. Next resolve the cached-header temporary in that parent.
