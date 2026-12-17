# RE-012 #3921 · Entry selection through annotation projection and cleanup

Component `info-api`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `92966d354891e4eb007e03f504207f1f85ed1c43`. All coordinates
are ELF VAs. Static only. Can the tokenConciseAnnotations collector call
a matching iterator, typed projection and destructor in one build?

## Observations

The [collector packet](../RE-012-info-annotation-collector-115/README.md)
traced a call from 0x2cfa4e3 into 0x2381930. Both iterator calls at
0x2381950 and 0x2381ad2 reach 0x294cb00. At 0x294cb96 a classification
call through rbp (slot 0x64e4ec8) returns a byte. Nonzero restarts
the scan. The unsigned bound check at 0x294cb9c precedes multiplication
by 344. A missing payload at row +128 also restarts the scan. At
0x294cbd9 the indirect call goes through 0x64e4dd8, whose RELATIVE
addend is 0x2f05140. It takes the address of that field and a stack
destination. The leading word of the result is tested again against
0x8000000000000000. The successful return stores the id from r13
at +0, that word at +8 and four 16-byte chunks at +16 through +79.

Cleanup calls at 0x2381b9c and 0x2381baf and the accumulated vector
drop at 0x22fe6d0 share 0x2311360. Its test at 0x2311384 and jle at
0x2311387 skip the free when the signed word at +48 is nonpositive.
For a valid Option<String> this covers both the absent sentinel and
a present string with zero capacity. The other releases cover the
first string, then each 24-byte item and its enclosing allocation.

## Independent model and results

[rows.rs](rows.rs) uses try_fold with early exit on the first hit.
[projection.rs](projection.rs) copies from a 96-byte source prefix into
72 owned bytes and omits the 24 bytes at +24. The source may be larger.
Field names, UTF-8, index key type, compiler options and crate boundaries
are hypotheses. The classifier remains external. There is no node link
or execution. The earlier single-crate Rust emitted 362 bytes for the
iterator and 173 for the destructor. Splitting crates alone retained
362 bytes. With try_fold, a PIE consumer gave 350 bytes and a direct
call. A PIC consumer gave 351 with the GOT call. Explicitly checking
optional string capacity before releasing the buffer recovered the
signed test and reduced 173 to 157 bytes.

At 16 consumer codegen units the B-tree step was 520 bytes. Seven
units restored 552 bytes but duplicated the classifier and projection
calls, growing the iterator to 530 bytes. Limiting LLVM loop unswitching
to threshold 12 preserved one call of each kind and retained the
552-byte tree step. The two panic Locations at 0x642fbc0 and 0x642e318
match the compiled navigate.rs records at 534:47 and 161:36. Both
target path pointers relocate to 0x43a956. The verifier checks the
path bytes and both sets of pointer relocations independently.

| FDE start | Role | Raw equal | Fields | After placement |
|---|---|---:|---:|---:|
| 0x2381930 | collector | 633 | 12 | 679/679 |
| 0x294cb00 | iterator | 331 | 5 | 351/351 |
| 0x2f05140 | projection | 299 | 10 | 339/339 |
| 0x2311360 | payload drop | 141 | 4 | 157/157 |
| 0x2eea710 | clone strings | 334 | 8 | 366/366 |
| 0x2ee7fd0 | drop strings | 116 | 2 | 124/124 |
| 0x22fe6d0 | drop rows | 92 | 2 | 99/99 |
| 0x231e050 | reserve | 130 | 3 | 142/142 |
| 0x231dc90 | grow | 217 | 4 | 233/233 |
| 0x2391040 | B-tree next | 536 | 4 | 552/552 |

Of ten complete FDEs, zero are wholly raw equal, all ten agree after 54
placements (2,829/3,042 raw bytes equal), and none are unmatched.
[compare.py](compare.py) checks thirteen internal references by exact
symbol or local section against the definitions in this build, including
the iterator call to the compiled tree step. The [record](comparison.json)
includes both streams, RELA, CFI, LSDA, slot and import checks. Addresses
are target-informed. PC32, PLT32 and GOTPCREL use S + A − P with addend
−4 and a slot address for GOT references. No masks. Shifting each
destination by one or flipping the first opcode must fail. Controls
include the unsigned bound, capacity transitions, empty and absent
strings, and the largest valid signed capacity.

All ten CFI programs agree exactly. Nine call-site tables agree,
including absent tables. In the projection only add r12,48 at +170
differs in cleanup coverage. All calls have identical landing actions.
The iterator's object Location refers to rows.rs line 99 column 53.
The target at 0x64768d8 refers to l1/src/spot_meta.rs line 119 column 33.
The control preserves this data difference. CIE, personality, classifier,
external calls, original types, runtime behavior, vtables and final
layout remain open. No gate or registry change. The iterator and
destructor already belong to assets and dex-registry respectively.
The tree step belongs to the [wave 20 dependency census](../RE-002-node115-wave20-mono-link/README.md).
The other seven bodies repeat the earlier comparison in a connected build.
## Separate classifier control

The slot loaded at 0x294cb20 is the token classifier also used at
0x2c207ab in [action admission](../RE-010-node115-admission-spot-classes/README.md).
The verifier places the previously recorded 416-byte class_token object
at 0x3c07600 with eight fields (388 raw bytes equal). This external
control is excluded from the ten-body total. The call at 0x294cb96
receives view +72 and the token id. Its test al,al and jne at 0x294cb9a
skip all 255 nonzero bytes. Under the RE-010 valid-map model a fixed
set hit or an index without a record returns 1, an indexed record
returns 2, and only a miss in both the fixed set and token map reaches
the bounds check. The projection treats its classifier argument as an
opaque pointer. The four-word prefix in rows.rs does not model the
second map or set at classifier offsets +0x90 and +0x1b8.

The existing four classification tests passed. A separate fresh build
reproduced the function bytes and operands but failed the existing
records.json equality check. Eight LLVM symbol suffixes differed
across token and pair. The [log](offline.log) preserves the failure
and field differences. No prior packet was modified. Next give the
consumer a full Classes argument and compare the two lookups at
0x3ed2180 and 0x3ed2280 in the same build.

## Reproduce

Use Bash at repository root with the locked allocator cache, Linux
x86-64 and fresh output directories. [offline.log](offline.log) contains
versions, input digests, both build logs and matching SHA-256s for all
10 selected crate objects. No captured binaries run.

```bash
set -e
p=research/work-items/RE-012-info-annotation-path-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p"/{rows,projection}.rs
for d in work/i17c work/i17d; do
 cargo +1.95.0 build --manifest-path research/work-items/RE-012-info-query-cleanup-115/Cargo.toml --release --offline --locked -j5 --target-dir "$d"
 deps=$d/release/deps
 out=$d/rows
 mkdir -p "$out"
 flags=(--edition=2021 -O -C overflow-checks=yes -C llvm-args=-rotation-max-header-size=6 --out-dir "$out")
 rustc +1.95.0 "${flags[@]}" -C codegen-units=16 -C relocation-model=pie --crate-type=rlib "$p/projection.rs"
 rustc +1.95.0 "${flags[@]}" -C codegen-units=7 -C llvm-args=-unswitch-threshold=12 -C relocation-model=pic -C lto=thin --crate-type=staticlib --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern projection="$out/libprojection.rlib" -L dependency="$deps" "$p/rows.rs"
 (cd "$out" && ar x librows.a $(ar t librows.a | grep -E '^rows\.(rows|projection)') && sha256sum rows.*.o)
done
diff <(cd work/i17c/rows && sha256sum rows.*.o) <(cd work/i17d/rows && sha256sum rows.*.o)
for d in work/i17c work/i17d; do python3 -B "$p/compare.py" "$d"; done
```
