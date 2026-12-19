# RE-002 #11387 #3929 · JSON response header in http 0.2.12

Foundation / vendored-crates, Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2911f2cf6a. Static analysis at ELF VAs. No executable is run.

## Binary observations

The FDE starting at 0x2e3cb60 contains contiguous argument setup and
a direct call at 0x2e3dd18 to [0x2acc470,0x2acc860). The two RIP-relative
pointers and lengths select `Content-Type` (0x617e88, 12) and
`application/json` (0x453040, 16). The candidate validates bytes,
including a horizontal tab exception at 0x2acc5d7, and handles an empty
value at 0x2acc603. It calls the append helper at 0x2acc6b6.
[Records](records.json) retain the setup and call bytes, the full
function hashes, symbols and each field. [bodies.bin](bodies.bin)
is one unmodified compiler section.

The http::response::Builder::header body matches 920/1,008 bytes raw
and all 920 bytes outside the 22 object PC32, PLT32 and GOTPCREL fields
(four bytes each). The previous HSE2 candidate differs in nine fixed
bytes in the empty path. Here the compiler emits mov r12d,1 before the
table LEA. The compiler emits identical bodies for two retained
specializations including string and byte-slice value inputs. The
literal caller supports a JSON response header. The precise Rust type
is unresolved. Only the existing window is updated.

Five direct helpers qualify from this same build, including matching
CFI and LSDA where present. These are the HeaderMap cleanup at 0x2ab3ff0,
RawTable cleanup at 0x2a030a0, try_append2 at 0x2aca2a0, Extensions
cleanup at 0x2ab3fa0 and response Parts cleanup at 0x2ab0600.
The import through 0x64e0358 resolves to HeaderName::from_bytes at
0x2e51370 according to the existing comparison. Our emitted helper is
479 bytes versus 997. Its failure remains in the report.

For the empty, promotable-even and promotable-odd Bytes tables at
0x6403fc0, 0x64040e8 and 0x64040c0 respectively, all five object
R_X86_64_64 entries per table map to target RELATIVE slots. The verifier
compares the complete compiler function referenced by each entry at
that slot's target FDE. All 14 distinct functions qualify, with
0x161c5b0 shared. Their unwind and recursive references remain unchecked.
These tables do not determine which incoming header-name vtable is used
by the indirect calls through offset 32.

## Compiler controls

With rustc 1.95.0 (59807616e) and Cargo 1.95.0 (f2d3ce0bd),
build.sh uses release ThinLTO, overflow checks, four consumer codegen
units, tikv-jemallocator 0.6.0 and bytes 1.11.1. The import build sets
LLVM inline threshold 250 and import instruction limit 300 on the final
binary crate. These are reproduction settings. They do not identify
the original compiler arguments.

| Single change | Observed result |
|---|---|
| Omit explicit import limit | 1,051 B with out-of-line Bytes conversion from Vec |
| Raise inline threshold to 325 | Same root, HeaderMap cleanup 512 vs 318 and name parser 1,184 vs 997 |
| Set 16 consumer units | 861 B |
| Switch bytes to 1.12.2 | 1,015 B, only bytes version and checksum change in the lock |

## Reproduce

From the repository root, Linux x86-64 with cached crates, GNU find,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. Use fresh c and d
under work/http-header-115. The final build in each directory replaces
its scratch manifest and lock to test bytes 1.12.2.

```sh
p=research/work-items/RE-002-http-json-header
bash "$p/build.sh" c
bash "$p/build.sh" d
python3 "$p/replay.py" >work/http-header-115/replay
diff -u "$p/offline.log" work/http-header-115/replay
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

Regenerate via replay.py --write and register.py --apply, stage the
packet and run make catalogue. The replay checks two independent builds
per configuration. It requires full STT_FUNC/FDE extents for positives,
checks CFI apart from trailing zero padding and LSDA on root and direct
helpers, and rejects a bit flip, shifted boundary and omitted relocation
via reader.inspect. Vtable methods have separate bit-flip checks.
No synthetic placement, helper credit or gate change. Allocator, imports,
panic targets, caller body, CIEs, whole-link and exact graph remain open.
Next isolate the name parser in its producer crate while retaining the
matching consumer and HeaderMap cleanup.
