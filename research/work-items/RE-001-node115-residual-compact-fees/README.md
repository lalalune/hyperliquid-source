# RE-001 #3929 · Compact fee tracker JSON rows

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 01977902f981362759d6b808a9be646dd01fbff2. Component fees.
Two previously excluded copies from [the pretty rows packet](../RE-004-fees-pretty-rows/)
have empty attribution in the S3 residual ledger. Can the same Rust sources
explain both at their own destinations? Static analysis only.

## Evidence

ELF VAs with exclusive ends. The writer at 0x3c2e340 loads the three bytes
`ftr` at 0x7b9f33, selects +0x7d8 and calls 0x3c1cf50 at 0x3c2e51e.
Its +0xb0 user_states and +0xf8 referrer_states arguments accompany
the keys at 0x7b9caf and 0x7b9cba. The decoded direct caller chains are

- 0x3c1d085 to 0x464f440, then 0x464f76d to 0x3c1ca20.
- 0x3c1d0b3 to 0x46506b0, then 0x46507b8 to 0x460eca0 and
  0x460f08d to 0x3c1f380.

Each child has one direct calling function in the scan. The keys and
callers support the FeeTrackerCompact allocation used in
[fee owner corrections](../RE-004-node115-fee-owner-corrections-3/).
The Rust names and nested types are inferred. Tail and indirect callers
remain open.

## Implementation and comparison

The unchanged MIT RE-004-fees-referrer-row/referrer.rs and
RE-004-fees-user-row/user.rs use the locked RE-004-node115-token-info-writers
harness. Two offline builds per row with rustc 1.95.0, LLVM 22.1.2, -O,
checked overflow, ThinLTO and 16 CGUs agree on both complete symbols.
The existing build script uses LLVM import limits 200 and 400 respectively.
These are probe settings. The rows exercise empty-map tests and conditional
entries in orders c/n/s/b/n_per_bucket and r/F/m/l/T.

| FDE | Raw bytes equal | Outside RELA | Fields | LSDA |
| --- | ---: | ---: | ---: | --- |
| 0x3c1f380..0x3c1f7b1 | 976/1073 | 961/961 | 28 | 0x2f7d54, 52 B |
| 0x3c1ca20..0x3c1cec9 | 1075/1193 | 1057/1057 | 34 | 0x2f7d04, 80 B |

Zero raw-equal functions, two relocation-qualified, zero unmatched in this
pair. Only compiler PC32, PLT32 and GOTPCREL disp32 operands with addend
-4 are placed. [comparison.json](comparison.json) records the symbol,
offset and destination for each. The original placements fail here.
All bytes agree with the new placements. Each byte's low-bit flip,
a one-byte truncation, a shifted start and wrong keys n_per_buckeT and f
fail. Both LSDAs match. FDE programs agree after removing four trailing
object nops for the user row. The CIE personality and PLT/GOT slots are
checked. The serde_json path suffix and line/column match, with build
path prefixes excluded.

## Reproduce

From the repository root with Python 3.12 and Capstone 5. Run only build
tools and the independent Rust fixtures (11 tests including subset,
width, map representation and layout checks).

```sh
set -eo pipefail
p=research/work-items/RE-001-node115-residual-compact-fees
base=research/work-items/RE-004-fees-pretty-rows
bash "$base/build.sh" | diff -u "$base/build.log" -
python3 "$p/check.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

To regenerate the evidence and upsert only these two placements use
`python3 "$p/check.py" --register` then `make catalogue`.

## Results and limitations

Only these two distinct extents count. Same-size reserve, string entry
and F entry helpers agree outside fields. Their secondary targets have
no new credit. Other helper sizes differ. No direct vtable reference
was identified. The original crate graph, helper closure, runtime
behavior and whole-ELF identity remain open. No gate change. Next check
the MessagePack s-field tests at 0x3c1f978 and 0x3c1ff24, whose compare
immediates and branch directions differ from the full tracker.
