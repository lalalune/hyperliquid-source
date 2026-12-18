# RE-001 #3906 · Removal from four hybrid maps

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `2cae1ee02cd52c9b1c8cd93011d74c8273bf0c72`.
Can one [base implementation](../../../src/node115-base/src/l1_map.rs)
explain both 711-byte removal functions, the oracle tracker and token
registration's owner consumption? This extends the [scalar study](../RE-001-node115-l1map-scalar-removal/)
to four 48-byte row layouts. Static comparison only. No gate changes.

## Evidence

ELF VAs before load bias. Each interval is a complete .text FDE, independently
checked against a rustc STT_FUNC occupying its own section. [census.json](census.json)
contains caller starts, instruction sites, compiler symbols, section hashes,
relocations and unwind bytes. [offline.log](offline.log) includes the raw call
instructions. These are selected direct edges, with no claim of caller coverage.

| Half-open range | Calls from | Role inferred from Rust | Raw equal | Equal outside fields |
|---|---|---|---:|---:|
| 0x3ce5a20–0x3ce5ce7 | 0x422182c | remove, 20-byte key | 690/711 | 687/687 |
| 0x3ce7940–0x3ce7c07 | 0x422ca8f | remove, second 20-byte key instance | 690/711 | 687/687 |
| 0x3ce7650–0x3ce793b | 0x366eb77, 0x366fae6, 0x38bac82 | remove, tagged key | 726/747 | 723/723 |
| 0x3ce6720–0x3ce6a33 | 0x3c49014 | remove, String key | 754/787 | 751/751 |
| 0x4558a10–0x4558cd2 | 0x3ce6757, 0x3cc688a | rust-alloc ring search | 686/706 | 686/686 |

Four first-party functions contribute 2,860/2,956 raw. The last row is a
rust-alloc control already registered as node115-upper-twin-4558a10 in
the top-level registry. Its fresh compiled hash matches that record. It
receives no further credit. Only the first four ranges are added. Across five distinct FDEs, 3,546/3,662 bytes match
directly and 3,534/3,534 match outside 32 four-byte fields. Zero raw-equal
functions, five relocation-qualified, zero unresolved among these five.

* The first two read the ring's value at row +24, test its dword at +32
  and use zero at output +8 for absence. Their tree calls at +0x37 reach
  0x39019f0 and 0x3903a70. Their ring search, collection and wrap-copy
  destinations also differ. Separate signed and unsigned layout probes
  produce distinct symbols and identical unlinked bytes. Signedness and
  nominal type remain unknown. Swapping the two destination lists fails.
  See [self exit](../RE-008-node115-staking-delegation/self-exit/) and the
  [bucket caller](../RE-008-bucket-guard-names-115/).
* The [oracle key](../RE-007-risk-oracle-tracker-remove/erase.rs) and
  four-word payload reproduce the call to 0x3902270 and the ring tag
  check against 2 at +0x112. At +0x16a the length is compared with 31.
  In all four instances a tree demotes below 32 after removal, even
  on a miss. A ring miss bypasses demotion.
* The [owner operation](../RE-001-i3914-l1-shared-rebuild-owner-consume/)
  uses a 20-byte value and a key requiring cleanup. The result occupies
  21 bytes. The stores at +0x2cd and +0x2d6 overlap. Changing only the
  private wrapper's export attribute produces 790 bytes, inserting
  `4c 89 f0` (mov rax,r14) at +730. The verifier compares both full
  sections and checks both sides of this insertion. Only the private
  787-byte body is registered. The String search has five memcmp calls.

## Implementation and comparison

[rows.rs](rows.rs) instantiates the MIT base module directly and reuses
the MIT oracle enums above. Two fresh builds per layout use rustc 1.95.0
ThinLTO, the [compile-only allocator model](../RE-001-node115-l1map-payload-inserts/driver.rs)
and the sysroot. No Cargo dependency graph is inferred. The verifier
imports the repository's nested-rows and formatted-entries comparators.
[bodies.bin](bodies.bin) concatenates the five original object sections
in table order. Each compiler PLT32 or GOTPCREL has addend -4 and zero
contents. Every signed displacement must resolve to its specified target.
The checks cover the free slot 0x64df4a0 including the RBP load and
indirect call at +0x294, memcmp GLOB_DAT, _Unwind_Resume PLT and jump
slot, personality slot, CIE/FDE programs allowing trailing NOP padding,
and LSDA bytes (24, 24, 20, 32, absent). No vtable dispatch observed.

The 15 additional distinct matching helper addresses have equal lengths
and no differences outside compiler fields. Their second-level targets
are recorded without claiming recursive equivalence. The two 711-byte
instances agree even on destinations within each corresponding matched
helper. Two iterator addresses remain open. At 0x3904b80 the new
938-byte body differs at 770 non-field bytes. At 0x39109c0 the build gives
958 versus 938. No credit for these supporting comparisons. In helper
records, fields list offset, kind and decoded destination only when
the surrounding bytes match. Full caller behavior, linked placement,
allocator identity and whole-ELF equivalence remain unresolved.

## Reproduce

From the repository root with work/ available, Python 3, Capstone and
pyelftools versions as logged. Only the independently compiled tests run.

```sh
p=research/work-items/RE-001-node115-l1map-removal-layouts
python3 -B "$p/census.py"
rustc +1.95.0 --edition=2024 --target=x86_64-unknown-linux-gnu --cfg owner --test "$p/cases.rs" -o work/removal-tests
work/removal-tests --test-threads=1
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

The initial export used --write on census.py and register.py followed by
make catalogue. Controls reject short, long and shifted targets, each
single-byte low-bit flip and a wrong destination for every relocation.
Rust tests cover wrapped shifts, distinct tags and counts 31–33.
Next isolate the dying_next consumer mix that changes the cleanup code.
