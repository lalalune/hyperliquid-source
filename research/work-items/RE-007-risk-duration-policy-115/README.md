# RE-007 #3916 · How do per-key overrides change a reference oracle policy?

Risk · Linux x86-64 node #115 · SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference and source baseline `7f21f18d2f99514a8d8d5c84635931ecb883bada`.

The Rust resolver at [config.rs](config.rs) matches **283/290 bytes raw,
282/282 outside two four-byte PLT32 operands**. Both called search
specializations match raw. Only the policy resolver is a new comparison.
A scan of the 131,278 registered node windows at
`58ecd3300e906f6d46272db018b3601db248243f` found no overlapping range.

## Evidence

[offline.log](offline.log) preserves the target instructions, caller excerpts,
raw object bytes and controls. [records.json](records.json) contains the exact
source and target hashes, offsets, RELAs, raw CIEs and FDEs. The complete
FDE spans ELF VA `0x4209a50..0x4209b72`, file `0x4208a50..0x4208b72`.
All jumps stay within this range. The only return ends at its boundary.

The sole RELATIVE slot pointing here is `0x64e8cc0`. Scanning .text for
RIP-relative indirect calls through this slot and decoding each enclosing
FDE yielded four users at `0x366e7fc`, `0x366ef1e`, `0x366f63e` and
`0x366f966`. The first and fourth use owner +64 and read the mode and
first flag at result +16 and +17. The second reads the leading word and
tests mode against two. The fourth has the [duration check's](../RE-007-risk-duration-115/)
caller Location at `l1/src/clearinghouse/oracle/reference_oracle.rs:211:25`.
These consumers and the [ReferenceOracleConfigs reader](../RE-007-risk-oracle-configs-json/)
support risk ownership. Other indirect dispatch forms remain unmeasured.

On a miss `0x4209b54` copies the full 24-byte default at map base +32.
A hit loads a 40-byte change from a 56-byte deque row or a tree value
array at node +184. Each field can independently inherit its default.

| Result offset | Override offset | Fallback condition | Instruction VA |
| --- | --- | --- | --- |
| +0 | +0 flag, +8 word | zero flag | 0x4209b05 |
| +8 | +16 flag, +24 binary64 | zero flag | 0x4209b14 |
| +16 | +34 mode | byte 3 | 0x4209ab5 and 0x4209af8 |
| +17 | +32 first flag | byte 2 | 0x4209b1f |
| +18 | +33 second flag | byte 2 | 0x4209b36 |

## Implementation and comparison

The field names and Rust types are inferences from these accesses and
the earlier MIT schema. The resolver borrows the default and passes it
to a separate merge expression only on a hit. A first attempt copying
the default before matching produced 289 bytes. Unknowns include
original source spelling, units of the first word and use of the final flag.

[resolved.bin](resolved.bin) is the unmodified whole STT_FUNC from two clean
rustc 1.95.0 builds. The only masks are object offsets +0x3a and +0x73,
both PLT32 with addend −4. The verifier checks the two destinations against
`0x35bde50` and `0x455bfa0`, matches all 338 and 743 helper bytes and checks
the calls in the linked fixture executable. Rust shares the tree search
section between two symbols. Both must span precisely that section. CIE
bytes and the resolver's FDE program agree. The search FDEs have four
extra alignment bytes in the object. The initial PCs and CIE distances
differ. No RIP-relative data or vtable references occur in the resolver.

[cases.rs](cases.rs) covers all 32 override masks, all three modes, both
special keys, three kinds on the same perp ID, wrapped deques and trees.
Each build passes 960 hits and 966 misses, checking zero values, signed
zero and NaN payload preservation. Reversing the deque comparator leaves
**all 290 resolver bytes unchanged** while changing the 743-byte search
to 842 bytes and failing the fixtures. Three other Rust mutations change
the resolver and fail the fixtures. Corrupt call operands, a redirected
slot, missing relocations, body flips and truncation are rejected.

## Reproduce

Run at the repository root on Linux x86-64 with `work/`, the duration
packet, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7 and Rust 1.95.0.
The verifier reuses the duration packet's map and key types and its ELF
readers. These direct rustc builds require only the standard library.
Only the independent fixture executable runs. No captured binary execution,
whole-link identity or gate change is claimed.

```sh
p=research/work-items/RE-007-risk-duration-policy-115
python3 -B "$p/verify.py" >work/risk-duration-policy-115.log
cmp "$p/offline.log" work/risk-duration-policy-115.log
rustfmt +1.95.0 --edition 2021 --check "$p"/*.rs
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Next, trace how the caller at `0x366ef1e` combines the leading policy word
with the adjacent mode test.
