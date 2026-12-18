# RE-006 #3915 • which insertion counters saturate?

Orderbook, Linux x86-64 node #115 only. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b157bfe957. Static ELF VAs and independent MIT Rust. The
[engine copy analysis](../RE-006-node115-engine-copy/pairs.log)
observed a 76-instruction shifted pair. This packet compiles both layouts
and follows eight direct calls, including four from the
[insert paths](../RE-006-node115-book-ring-append/).

## Observations

| Complete .text FDE | Caller sites | First map | Second map | Total |
|---|---|---|---|---|
| 0x5919540..0x5919660 | 0x58fbf32, 0x59014ac, 0x590be23, 0x5910089 | +0x14d8 | +0x15a8 | +0x15d8 |
| 0x5919660..0x5919780 | 0x58fdbac, 0x58ff832, 0x59040c3, 0x5908329 | +0x968 | +0xa38 | +0xa68 |

RDI points to a 20-byte key, RSI supplies the code and RDX points to
state. At +0x2f, the first hash consumes two words at map +56 and +64
and the original key pointer. The copied key, entries and hash feed a
lookup at +0x6c. Both occupied and vacant branches converge on the
entry default at +0xaf. The qword at result +32 increments. The
sequence inc, mov -1, cmove selects u64::MAX if the addition wraps.
At +0xca the full 64-bit code is compared with 10. Inequality skips
to +0x111. Equality increments the total before the second map entry
and default calls at +0xf7 and +0xff. The returned qword increments.
Both conditional increments use the same saturating rule.

## Implementation and comparison

[lib.rs](lib.rs) models the key as a user and the two maps as IndexMap
and L1Map. A 64-byte first payload puts the counter at +32 in a
96-byte bucket. Only the counter is interpreted. In particular, the
target default helper at 0x582c250 zeroes the first 48 bytes and writes
other fields in the tail. The all-zero Rust array models the observed
counter default only. Code 10's business meaning, full payload and
concrete enclosing types are unknown.

[verify.py](verify.py) builds twice with ThinLTO, two codegen units,
overflow checks, PIE, save-temps and LLVM inline threshold 80. It uses
the repository L1Map and locked licensed indexmap 2.10.0, hashbrown
0.15.4 and equivalent 1.0.2. Four inlining choices in temporary source
copies force both IndexMap entry layers inline and keep hash and
RawTable::find out of line. The vendored files are unchanged. This is
a code generation experiment. Original dependency versions, flags and
source attributes remain unknown. A by-value key with unmodified
dependencies and 256 units produced 173 bytes at threshold 80. With
the grouped secondary counters and these annotations, one unit yielded
298 bytes and three yielded 308.

The two STT_FUNC sections each agree with 268/288 bytes before linking.
All 20 differences per function lie in five R_X86_64_PLT32 fields with
addend -4. To place them the verifier decodes **outside** siblings
0x5919780 and 0x5919fc0 at +0x43d, +0x489, +0x566, +0x5ae and +0x5be.
Both give 0x4ef4560, 0x4eff000, 0x582c250, 0x4dc85c0 and 0x4da4fb0.
Each helper has a separately registered role and body hash. This tests
a shared specialization hypothesis. No displacement comes from the
two compared bodies. Applying S+A-P gives **576/576 bytes**, zero
masked and zero unmatched across two distinct targets. Each 76-byte
FDE also matches after placing the CIE pointer and start PC. One
24-byte CIE is shared. Neither FDE has an LSDA. No metadata or helper
bytes are registered here.

[windows.json](windows.json) records all input differences, relocations,
frame bytes, hashes and sites. [offline.log](offline.log) records tool
versions and raw results. Per target, 16 controls cover CIE and FDE
corruption, missing and mistyped relocations, shifted placement, wrong
layout, five wrong helpers and five source flips including both ends.
Model tests exercise offsets, keys differing only at byte 19, codes on
both sides of 10, repeats and saturation of all three counters.

## Reproduce

From the repository root on Linux x86-64 with Rust 1.95.0. Tests execute
only the model with the original vendored dependencies.

```sh
d=research/work-items/RE-006-i3915-insert-counters
cargo +1.95.0 test --offline --locked -j4 --manifest-path "$d/Cargo.toml" --target-dir work/count-tests
python3 "$d/verify.py" >work/count-replay.log
diff -u "$d/offline.log" work/count-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Initial registration adds `--write` to the verifier and uses the existing
orderbook FDE registrar, followed by `make catalogue`. No gate change.
The other payload fields, helper internals, data and vtables, and the
full insertion transition remain open. Next trace how 0x5919780 and
0x5919fc0 use the same maps on their additional branches.
