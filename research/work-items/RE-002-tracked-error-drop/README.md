# RE-002 · Tracked serde_json error cleanup at 0x2ca3ba0

#11387 / #3929, foundation allocation, vendored-crates dependency.
Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 6b159483d3. Static ELF VAs, exclusive ends.

## Evidence

The [old 219-byte candidate](../RE-002-i3929-harness-same-extent-wave3/)
differs from this build at byte 159 alone. At 0x2ca3c3e the target
takes the address of the I/O payload at +8 (`48 8d 7b 08`). The old
object loads a word there (`48 8b 7b 08`). At 0x2ca3c42 the target
calls 0x2c96c90. This follows a loop over 32-byte segments, checking
tags 1 and 2 before freeing string storage. A 40-byte allocation is
released after the payload and on the unwind path.

The 95-byte boxing function at 0x27740f0 places the vtable 0x644eb40
and its cleanup calls 0x2ca3ba0 at 0x277413c. The first table word
and the secondary table at 0x644eb20 both resolve to this destructor.
Size and alignment are 32 and 8. The [records](records.json) retain
all nine primary table relocations and target destinations. Debug
and Display at +24 and +32 reach 0x2cd5270 and 0x26e3080. Both
complete methods qualify in all four builds. Slots +48 and +72
share one target, as in the one-unit objects. The 16-unit object has
separate symbols. Other table methods, including type_id, remain
unverified. See also [extended error slots](../RE-005-node115-extended-error-slots/).

## Implementation and comparison

[main.rs](main.rs) boxes a serde_path_to_error::Error of serde_json::Error
as a Send + Sync error and retains the drop function pointers. The
one-unit consumer with the I/O drop pointer reproduces [0x2ca3ba0,0x2ca3c7b)
with 191/219 bytes raw, 191/191 outside seven four-byte PLT32 and
GOTPCREL fields. Five allocator references use 0x64df4a0 resolving
to 0x635de30. The last call targets 0x63f0a50. The I/O helper
is still 173 vs 209 bytes. The retained CFI programs match after
discarding trailing DW_CFA_nop padding and the destructor LSDA matches
all 20 bytes. CIE, personality and linked helper closure stay open.

Removing the I/O drop pointer gives 338 bytes. Keeping it and using
16 consumer codegen units gives 215 bytes. Changing serde_path_to_error
0.1.17 to 0.1.20 still yields the same qualifying cleanup. This supports
an argument-passing explanation, without identifying the original
consumer, codegen settings or unique crate release. The 95-byte
boxer and both formatters are cross-checks only. The single existing
HSE3 window is replaced with the old candidate retained. No new
sysroot window or gate change.

## Reproduce

Use Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc 1.95.0
(59807616e, LLVM 22.1.2) and the offline Cargo cache. The [script](build.sh)
uses the [tracking probe's locked graphs](../RE-002-json-content-tracking/),
serde_json 1.0.152, serde 1.0.229, the repository jemalloc ABI probe,
ThinLTO, overflow checks, opt-level 3 and saved objects. From the
repository root with fresh build names, run

```sh
p=research/work-items/RE-002-tracked-error-drop
bash "$p/build.sh" b
bash "$p/build.sh" c
python3 "$p/compare_drop.py" b c >work/drop-path-115/replay
diff -u "$p/offline.log" work/drop-path-115/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register.py"
```

Use compare_drop.py b c --write to refresh the two-build comparison,
register.py --apply to register. Neither binary is run. [Log](offline.log)
columns are variant, address, object and target lengths, raw and
non-relocation equal bytes, qualification. Unequal lengths have no
aligned counts. Each dropped field, one-byte boundary shift and
low-bit mutation outside a field must fail. Next test whether a
different upstream error consumer retains the same I/O helper extent.
