# RE-009 #3923 · Address drain and uncommitted row cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 3efdaa43c990291ea94411f902fefb2a385214d2. Two rust-core drop
specializations for Rayon, allocated to abci. No gate change.

## Evidence

The drivers from the [row collector packet](../RE-009-abci-row-collect/README.md)
all call one routine at +0xb9 and +0x113. Native call sites are
0x5b3dac9/0x5b3db23, 0x5b3dd49/0x5b3dda3 and 0x5b3d849/0x5b3d8a3.
The complete FDE is ELF VA [0x5b20d20, 0x5b20dfc). The four input words
are consistent with the vector reference, range start, end and original
length in Rayon's Drain. At +0x18 the current and saved lengths are
compared. If still equal the normal vector drain path checks both bounds.
Otherwise an empty range restores the saved length, and a nonempty range
ending before the original length moves the tail. Both moves scale the
count by 20. The checked length addition binds rayon/src/vec.rs:171:34.
Two range checks bind Rust slice/index.rs at 1020:51 and 1031:55.
This is consistent with the address width observed upstream.

The corresponding bridges 0x5b355d0, 0x5b3a940 and 0x5b37760 call
ELF VA [0x5b0b540, 0x5b0b5c0) at 0x5b359b3, 0x5b3ad23 and 0x5b37b43.
In each bridge the LSDA range [+0x386,+0x39f) covers a panic call next
to a reference to the prefix `too many values pushed to consumer`.
Its landing pad +0x3d8 drops a stack temporary at rsp+0x150, then
drops the row slice through 0x5b0da90 and resumes unwinding. The range
[+0xcd,+0x137) instead enters at +0x3d3 and jumps over the single-row
drop. The first path is consistent with failing to commit the next row
when the consumer is full. This does not establish dynamic reachability.

The single-row destructor reads the inner vector at +24/+32/+40,
advances its pointer by 144, and uses the capacity and pointer at
+32/+40 within each element. Zero capacities skip deallocation.
The outer release scales capacity by 144. The probe exposes the Rust
destructor as a function pointer to retain its symbol. Only this drop
glue is compared. The opaque words and Vec<u8> are layout inferences.

## Reproduce

From repository root with Python 3.12 and repository dependencies on
Linux x86-64. The [list recipe](../RE-009-abci-row-lists/verify.py) uses
the locked vendored risk probe offline, Rayon 1.10.0 and rayon-core 1.12.1.
[drain.rs](drain.rs) uses rustc 1.95.0 LLVM 22.1.2, edition 2024, opt-level
3, overflow checks enabled, four codegen units, PIE relocation model,
staticlib, save-temps, ThinLTO. No captured execution.

```sh
d=research/work-items/RE-009-abci-row-drain
rustfmt +1.95.0 --edition 2024 --check "$d/drain.rs"
python3 -Bu "$d/verify.py" >work/row-drain.log
cmp work/row-drain.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Register from the baseline with this packet present via
`bash "$d/register.sh"` followed by `make catalogue`.

## Implementation and comparison

Two compiles reproduce [the same two STT_FUNC bodies](bodies.bin).
[The census](census.json) records the exact FDEs, raw differences,
object fields, placement bindings, frame data, and route bytes.
Only the two FDEs with direct calls above are registered.

| Start | Raw equal | Equal outside fields | Four-byte fields |
|---|---:|---:|---:|
| 0x5b20d20 | 196/220 | 188/188 | 8 |
| 0x5b0b540 | 122/128 | 120/120 | 2 |

Neither matches raw. Both match after placing the observed PC32 and
GOTPCREL destinations with addend -4. CFI agrees without personality
or LSDA. Both memmove calls bind the same GLOB_DAT slot through dynsym.
Panic calls bind RELATIVE targets. The allocator load and tail jump
use GOT 0x64df4a0 resolving to 0x635de30. The drain has one qualified
hit among all equal-size FDEs. Row destructor hits 0x4c29b40 and
0x57d7290 lack the selected bridge edges and receive no credit.

[The log](offline.log) covers one bit flip per byte and two destination
substitutions per function. Placement rejects all 352 mutations, including
those invisible to a masked comparison. Key widths 16 and 24 yield 212
and 220 bytes and both fail. Shifting the nested allocation eight bytes
without changing row size fails even though the code remains 128 bytes.

No driver or whole-program identity is established. The unused-range
cases follow from static analysis. The reachability of each case in
these callers, application ownership, allocator bodies and actual libc
behavior are open. Next compare a 324-byte driver with both length loads,
a consumer copy and out-of-line drain cleanup.
