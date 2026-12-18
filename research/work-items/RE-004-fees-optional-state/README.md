# RE-004 #3913 · How does JSON decode optional UserFeeState?

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree b3cb0dcbab751c3ec8fcfe678eb7c0809c62bdc7. Static only.
Three complete dependency specializations qualify after relocation.
No first-party byte credit or gate change.

## Evidence

All intervals use ELF VAs and exclusive ends. The decoded E8 search
finds two calls in 0x1ef6e90 at 0x1ef751f and 0x1ef777c. The wrapper
is the only direct caller found for the nested reader, at 0x22a7605.
Indirect and tail callers remain open.

| Function | FDE | Interval | Raw equal | Fields |
|---|---|---|---:|---:|
| serde_core Option | 0xcf72f4 | 0x22a74f0..0x22a76be | 438/462 | 6 |
| serde_json deserialize_struct | 0x10c3024 | 0x1e93670..0x1e94259 | 2844/3049 | 53 |
| serde_json deserialize_struct, inline cleanup | 0x12868d0 | 0x401e9c0..0x401f5ea | 2908/3114 | 54 |

The wrapper skips whitespace with mask 0x100002600, compares n u l l
and stores tag zero on success. Truncation and a wrong suffix select
codes 5 and 9 before the call to 0x1d77b20. The non-null path passes
12 bytes UserFeeState at 0x5ff7ab and four field names through 0x6440690.
The four RELATIVE slots point to r, b, t, s at 0x5fe8db, 0x5fe98d,
0x5fe98e and 0x5fe819. Success copies 120 bytes past tag 1. The error
path stores a pointer past tag 2.

Inside the reader, the two key dispatch tables start at 0x5d0678 and
0x5d06c4. Each has 19 signed offsets for b through t. Only b, r, s
and t have distinct handlers. Both tables resolve to the same instruction
boundaries. The verifier evaluates all 38 object PC32 entries against
the body and checks the linked data. The map and array paths both call
0x1e3f860 for a four-double array, 0x1e24050 twice for floating values
and 0x22a6710 for Option<FeeTrial>. The duplicate-field branches select
the four one-byte literals and use the format at 0x43351a. The Expected
table at 0x6424df0 has a method at +24 resolving to 0x292cd90. Its
25 bytes agree after placing the reference to struct UserFeeState
at 0x7b9b87. The verifier checks the PC32 reference, object R_X86_64_64
and target RELATIVE entry separately.

### Longer reader and error cleanup

The other wrapper at 0x4515be0 is called at 0x408835b and 0x40886f9.
It calls the longer reader at 0x4515cf5. In that reader the dispatch
tables are at 0x7bffc8 and 0x7c0014. Both readers send b, r, s and t
to offsets +0x323, +0x459, +0x3fd and +0x4b5. The other entries go to
+0x380. The longer reader uses Expected at 0x6480020 and fmt at
0x3c4d370 with the same 19-byte string. Its array, f64 and trial helpers
are 0x3fd50f0, 0x3fbc520 and 0x4518790.

Without the io_context configuration the short reader calls
drop_in_place<ErrorCode> at 0x1daeb80. Adding a second derived JSON
reader with a skipped optional I/O error field makes another user of
I/O cleanup. In this build ErrorCode cleanup is inline. The long reader
calls drop_in_place<std::io::Error> at 0x3f38b20 from +0x830 and +0xaa3.
The two readers differ by 65 bytes. Treating the short build as a
candidate for the longer extent fails before relocation. The auxiliary
Event type is compiler context only. Its presence in #115 is unknown.

The corresponding Result cleanup functions at 0x1d92520 and 0x3f1aa60
are 78 and 116 bytes respectively. The replay places all 19 object
fields across those two functions and their ErrorCode and I/O cleanup
callees. The allocator slot 0x64df4a0 resolves to 0x635de30.
Indirect destructor targets remain open. No helper gets new credit.

### The Expected methods distinguish an array from a tuple

At 0x1e3f860 the five PC32 references to 0x641fe30 point to an
Expected vtable. Its +24 RELATIVE entry selects 0x26a1700. The 25-byte
method loads 20 bytes at 0x5f3ca7, “an array of length 4”. The second
reader reaches 0x3fd50f0, table 0x647acb8, method 0x38db9a0 and the
same text at 0x79ebad. Both array methods match after placing their
literal fields. The f64 methods at 0x26a17a0 and 0x38db900 both point
to 0x945180. The final indirect formatting calls remain open.

The [secondary check](support.py) follows the compiler's references
through those tables. A tuple rebuild gives exactly the same unlinked
3049-byte UserFeeState reader and 939-byte rate reader as the array
build. Its method instead loads “a tuple of size 4”. This rejects the
tuple even though testing four numeric inputs alone cannot separate them.
The array model also checks the error for lengths zero through three
and rejects five elements.

### Helper placements and unwinding

Across both builds, 10555 of 11392 bytes agree raw in 26 supporting
FDEs. Placing 96 PLT32, 68 GOTPCREL and 52 PC32 operands gives complete
code agreement. The replay binds object calls by symbol, checks the
memcpy GLOB_DAT import and RELATIVE slots, and checks two 33-entry
branch tables per build. All 132 destinations are instruction starts.
Both Option<FeeTrial> helpers pass FeeTrial at 0x458df0 and the keys
b, n, e through 0x6440660 and 0x64767f0. The replay compares the three
object pointers with all six ELF relocations and checks key order.

All 91,136 single-bit changes in these helper bodies fail. A further
36 corruptions in the evidence view after authentication fail, including
changes to the two array messages, both vtable slots, dispatch targets,
key bytes, GOT entries, unwind programs and exception tables. Eight LSDAs
match across 208 bytes. CFI matches except for four additional trailing
DW_CFA_nop bytes in each wrapper object at 0x22a6710 and 0x4518790.
The raw records retain these differences. Matching a call operand
establishes its destination but leaves the next callee body open.

## Reproduce

From repository root, Linux x86-64, Python 3.12, Capstone 5, GNU nm,
rustc 1.95.0 (59807616e, LLVM 22.1.2). Only independent Rust tests run.
Use the existing locked [TokenInfo harness](../RE-004-node115-token-info-writers/harness/)
for serde 1.0.229, serde_json 1.0.154 with raw_value and unbounded_depth,
chrono 0.4.38 and jemalloc. The probe uses -O, overflow checks, 16 CGUs
and ThinLTO. The original compiler options and dependency lock are unknown.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-optional-state
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Regenerate census.json and bodies.bin with `python3 "$p/census.py" --write`.
[Build and fixtures](build.log), [offline comparison](offline.log),
[unlinked functions](bodies.bin), [target bytes, object fields, calls,
helper bytes and unwind records](census.json).

## Implementation and comparison

The [MIT probe](state.rs) adapts the field model of
[the MessagePack visitor](../RE-004-node115-fee-state-visitors/).
Passing the four-element array through unchanged gave a 3032-byte
reader. Destructuring and rebuilding the array in wire order gave
3049 bytes. The wrapper alone could not distinguish these. The Date representation and economic interpretations
of the lanes remain hypotheses.

Two builds per configuration agree. Zero raw-equal bodies, 6190/6625 raw bytes equal.
All bytes agree after S + A - P for 31 PC32, 62 PLT32 and 20 GOTPCREL
four-byte fields. The addend at each reader +0x2ee is 72, selecting the
second table from the same symbol. All others use -4. The checks
reject 53000 individual bit flips and a rebuild changing s to S with
identical wrapper code. Four Rust tests cover sizes, all ASCII prefixes,
truncated and invalid null, trailing input, defaulted fields, duplicate
keys, array width and a leap day. These are model controls.

All three CFI programs agree. The reader LSDAs agree at 0x1d6634 for 100
bytes and 0x32098c for 92 bytes. The replay checks the personality slot, _Unwind_Resume PLT and
GOT destinations. The de.rs panic lines 1838 and 1849 agree. The read.rs
Location is line 597 in this build versus 570 on target. Both have
column 9. Source paths also differ. Data identity remains open.

## Remaining gaps

The indexed start scan with room before the next start found one
other full wrapper at 0x4515be0. Both calls differ, reaching 0x401e9c0
(3114 bytes) and 0x3ef3450. No credit for this copy. Each reader
has just one hit in that scan. For each reader 13 same-build helpers
agree after placement. The error and peek_error helpers for the first path
measure 207 bytes each versus 71 and 102 on target. The second path also
has a 207 versus 102 byte peek_error discrepancy. The [separate constructor comparison](../RE-002-node115-json-reader-error-copies-link/) covers those target extents in a different build. Whole-image placement,
data and vtable identity and the component denominator remain open.
Next resolve the FeeTrial readers at 0x1e72a10 and 0x4011720. The
probe produces 2207 and 2269 bytes versus 2285 and 2347 in the ELF.
