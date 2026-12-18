# RE-007 #3916 · Margin tier range selector 0x3cd80d0

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Risk. MIT. Based on the independent Rust and static readers in
RE-007-risk-tier-bounds at 36767cf80db5bc0ce21fd4811fd86efdbba4eaba
and the existing src/clearinghouse/src/margin_tiers.rs layout.

## Result

The **450-byte** STT_FUNC now spans the entire .eh_frame FDE at ELF VAs
[0x3cd80d0, 0x3cd8292). It agrees at **426/450** raw byte positions and
**422/422** positions outside seven four-byte object RELA fields. Two
rustc 1.95.0 builds agree on the bytes and relocation records. The
catalogue retains the 448-byte prior candidate behind the same risk
window. Neither the alternate forms nor the shared helpers add windows.

## Reproduce

Run from the repository root on x86_64-unknown-linux-gnu with the
1.95.0 sysroot, GNU readelf 2.42, Python 3.12, pyelftools and Capstone
5.0.7. No external crates or captured code execution. The reader imports
the preceding packet's replay.py, which uses the range ABI checker and
the margin-bin object and unwind readers. See offline.log for the full
object and target hex, compilation commands and symbol bindings.

```sh
p=research/work-items/RE-007-risk-tier-selector
bash "$p/run.sh" > work/tier-selector.log
sed -E 's/finished in [0-9.]+s/finished/' work/tier-selector.log | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Regenerate payloads with `bash "$p/run.sh" --write`. To upgrade the
prior comparison use `python3 -B "$p/register.py"` and `make catalogue`.

## Observations

The static E8 search confirms nine direct callers by decoding from their
containing FDE starts. They include the margin calculations at 0x38b532d
and 0x38b54dd. See records.json for the extents and instruction bytes.
The register allocation now agrees through the guard and the flat search.
The static certificate checks all 27 valid tag and key ordering classes
and rejects five. The target empty-tag store precedes the join at +414.
The flat path orders its five writes starting at +391 with tag 1.

| Field offset | RELA kind | Observed destination |
| --- | --- | --- |
| 151 | PLT32 | 0x35c14a0 tree edge search |
| 181, 281 | PLT32 | 0x4550ee0 count keys through endpoint |
| 235, 259 | PLT32 | 0x45510d0 count keys below endpoint |
| 435 | PC32 | 0x6484f70 Location, path 0x44d3f6, core slice/index.rs 1020:51 |
| 446 | GOTPCREL | slot 0x64df570 with RELATIVE addend 0x16817e0 |

All addends are -4. The sole mask covers these 28 bytes. Applying
the observed operand destinations to the original zero fields reproduces
450/450 bytes. This placement is conditional on the target link choices.
Each direct call symbol is followed to its independently compiled body.
The two pairs of deque helpers match 228 and 226 bytes raw respectively.
The tree search agrees at 1357/1429 raw positions, with the remainder
inside 18 relocation fields. Its internal dependencies stay separate.
The wrapper CIE and CFA program agree up to four trailing object zeroes.
No LSDA, personality or vtable is needed in this function.

## Compiler experiment and limits

The earlier 448-byte build interchanged r12 and r15, shortening two memory
compares. Moving the flat interval test into each upper-bound arm restores
the target registers. Each arm returns early for n < start and otherwise
yields n as the end. At the merge both indices are unchanged. Thus
start <= end follows locally for every continuing path, independently of
key order. The hinted build communicates this fact with Rust's unsafe
assert_unchecked. This is a code generation experiment confined to the
packet. An ordinary assertion at that point builds to 492 bytes, retained
in offline.log. The compiler hint, optional iterator construction and
simplifycfg sink option are hypotheses about how to reproduce the bytes.
The original source and build settings are unknown.

Both the hinted and checked forms run the same tests. Each covers 5,292
sorted bound/storage cases including all ring splits, empty stores and
internal tree rows, plus 11,907 additional index-safety cases on five
keys with duplicates or arbitrary order. The latter make no selection
claim. One bit flip at each of the 450 target bytes must fail placement.
The mask alone detects 422. Omitting each field and swapping the two
partition destinations also fail. No native differential execution.

The panic body, internal tree operands, indirect callers and complete
risk denominator remain outside this comparison. No gate change.
Next follow the exact range output through the remaining callers.
