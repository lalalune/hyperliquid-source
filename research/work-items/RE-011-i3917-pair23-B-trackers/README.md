# RE-011 #3917 · Which maps use the two largest bridge leads?

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `bridge`, reference `979e2fa219541d989738686f494d3d5c00d0d557`.
All addresses are linked ELF VAs. The verifier reads the original .eh_frame
records and maps sections to file offsets. It uses no address seeds.
The [comparison](records.json) includes the complete FDE hashes, selected
instruction bytes and call chains. No progress or registration change.

## Observations

The issue singled out two large functions whose nearest compared neighbours
suggested bridge ownership. The current registry calls 0x34f2b10 a copy of
[wave 8](../RE-011-i3917-bridge-fde-wave8/) with seven unresolved targets.
The [validator insertion packet](../RE-010-node115-validator-vacant/)
stopped at 0x3705490. This check joins the two and distinguishes the
destructors emitted for two 32-byte-key, 72-byte-value maps.

* Registration reaches 0x36c8a10 through 0x2c070bc and RELATIVE slot
  0x64e7868. On the vacant arm the calls are 0x36c9325 → 0x3f1a200,
  0x3f1a249 → 0x3705490, 0x37054f3 → 0x34f2b10. The last body has
  six value drops to 0x34ab8e0 and one pair drop to 0x34aecb0.
  The value drop at 0x34ab936 shifts the capacity left by five and
  passes the byte size to the deallocator through 0x64df4a0.
  This is consistent with the 32-byte inner rows in the validator model.
* The withdrawal path uses 0x44d7df5 → 0x3f0eb10, 0x3f0eb42 →
  0x368c5b0, 0x368cca7 → 0x3f161e0, 0x3f1627e → 0x370e7d0,
  0x370e833 → 0x34e97b0. Its six corresponding calls select
  0x34a5c20 (202 bytes) and the pair call selects 0x34a6ad0
  (204 bytes). At 0x34a5c86 and 0x34a5c8a the first destructor
  multiplies capacity by 32 and then three, consistent with
  96-byte inner rows. All 50 other external destinations agree.
  The two unlinked compiler sections for insertion are identical.
  Sending the validator build to either withdrawal destructor
  violates the callee checks even though both fields are relocations.
* In the [latency EMA input path](../RE-008-node115-ema-input-copy/),
  0x2e0a7e4 uses slot 0x64e8710 → 0x5a722f0. This wrapper takes
  owner +0x108 and calls 0x4de2150. Its tree arm reaches 0x514ef40
  at 0x4de236a and 0x4de2416. Inside this 6,032-byte helper, the
  parent pointer is at +0x210, the parent index at +0x270 and the
  node length at +0x272. The caller follows the first child at +0x278.
  Instructions at 0x514efe5..0x514effd address slot * 48 and
  +0x218 + slot * 8. The 48-byte rows contain a 12-byte quantity
  at +0x20, accessed as eight and four bytes. The second context
  pointer is dereferenced at 0x514f2cc..0x514f2d5. A nonempty input
  reaches a subtree clone at 0x514f2f7 given a valid root.
  On the removal path 0x5150507..0x515050e decrements the pointed-to
  length and 0x5150543 calls the B-tree removal helper 0x4d30990.
  The output spans 56 bytes followed by a separate cursor writeback.
* Separately, 0x44d2744 calls 0x44f9bd0 in the bridge state writer.
  Compared with the 407-byte 0x5b6aa70 copy, the five one-byte loads
  give the same `r c b i a` keys at different addresses. All ten
  direct calls reach unequal-length bodies. The four respective
  FDE size pairs are 1,270/1,201, 713/735, 713/735 and 626/405.
  The raw destination pairs and field offsets are in `records.json`.

## Interpretation

Assign the two leads to the validator registration insertion and the
latency EMA tree walk respectively for caller accounting. 0x34f2b10 is
a Rust allocation library specialization. 0x514ef40 is consistent with a
B-tree extracting iterator over eight-byte keys and 48-byte values with
11 slots per leaf, including inlined application logic. The logical key,
the complete predicate and a unique source owner remain unproved.
These chains establish uses. They cannot exclude additional indirect
callers. The dispatcher pair requires separate helper comparisons.

## Implementation and comparison

`probe.rs` keeps the two directions of the nested map iterator visible
to ThinLTO and uses the existing MIT `entry.rs` unmodified. Its address
to u64 weights map and two 20-byte fields are a layout hypothesis.
An initial scratch build without the two iterator roots and with wave 8
LLVM options (-inline-threshold=225 and -import-instr-limit=72) gave
5,205 bytes for insertion and 39/40 bytes for value/pair drop. The new probe yields
the following complete sections across two fresh builds.

| Target | Operation | Raw equal | Equal outside RELA | Fields |
|---|---|---:|---:|---:|
| 0x3f1a200 | vacant wrapper | 206/213 | 205/205 | 2 |
| 0x3705490 | tree insert_entry | 439/483 | 439/439 | 11 |
| 0x34f2b10 | insert_recursing | 4858/5086 | 4858/4858 | 57 |
| 0x34ab8e0 | value drop | 148/155 | 147/147 | 2 |
| 0x34aecb0 | pair drop | 148/155 | 147/147 | 2 |
| 0x36dc040 | second value drop | 148/155 | 147/147 | 2 |
| 0x3905690 | inner dying_next | unmatched | 769 differences outside probe fields | |
| 0x454d120 | deque insert_mut | 320 target, 319 probe | extent mismatch | |

For these eight targets, zero raw-equal, six equal outside 76 four-byte
fields, two unmatched with this probe. The unmatched helpers have other
registered representative builds. Their failure here remains relevant
to the integrated candidate. [Unlinked sections](unlinked.bin) include
both negative results. No extent trimming, register changes or vtable masks.
No additional numerator credit.

ELF RELA kinds 2, 4 and 9 each have addend -4. The verifier compares
the field geometry with a full linear Capstone decode. It checks the
call symbols against observed destinations, the GOT and PLT bindings,
literal contents and relocated panic paths with line and column. These
are retrospective destination checks. The script uses the decoded target
addresses to check displacement arithmetic and claims no independent
placement result. Four unwind records agree after resolving pointers.
0x3705490 and 0x34f2b10 differ by terminal CFA padding, with matching
LSDA tables of 6 and 20 ranges respectively. Six controls reject wrong
drop callees, a wrong destructor copy, a GOT swap, a Location swap and
an instruction change. The three native Rust tests exercise deque
bounds, tree splitting and field layouts on the model.

## Reproduce

From the repository root with `work/` present, Python 3.12.14,
Capstone 5.0.7, rustc 1.95.0 (59807616e, LLVM 22.1.2), the
x86_64-unknown-linux-gnu target and cached wave 8 lockfile dependencies.
Observed on Darwin 25.6.0 arm64. The [log](offline.log) records output.

```sh
p=research/work-items/RE-011-i3917-pair23-B-trackers
python3 -B "$p/verify.py"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

`--write` regenerates the two artifacts. Exact compiler commands are in
`build` and `main`. Cargo builds the locked tikv-jemallocator Rust library
offline. Its jemalloc native build script is bypassed via the documented
Cargo links configuration, preserving its prefixed ABI. Only unlinked
Linux objects are emitted. Native allocator code, final link, libc,
unseen paths and whole-node equivalence are outside this comparison.
Only the host Rust unit tests run. No captured binary is executed.

Next compare block ordering of the 938-byte dying_next and determine
why the ring insertion is a byte short in the same build.
