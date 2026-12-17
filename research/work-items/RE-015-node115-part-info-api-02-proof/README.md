# RE-015 #3921 | #115 position JSON special values

Worker part-info-api-02, info-api. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Independent MIT probe.
Only this packet changes. The commit containing it identifies the replay.

## Evidence

Change types: non-ui

Proof of change: RE-012-position-integer-115/position-json limited its probes
to finite amounts. RE-004-node115-exact-float-routes already established the
precision template and three special texts at helper level. This extends
the comparison to the actual position writer, both signs of every one-hot
52-bit fraction at exponent 2047 (including signaling encodings), all-ones
fractions, both infinities, signed zeros and adjacent maximum finite words.
Each of 112 inputs rotates through three distinct lanes under all four
optional presence combinations. Present NaNs become the JSON string "NaN"
regardless of sign or payload. Infinities become "inf" or "-inf". Absent
prices alone become null. The existing Rust already satisfied these cases,
so no production edit was needed.

Test results: 448 rows, 1,344 decoded field comparisons each at opt 0 and
3, zero differences. In memory only, changing byte 0x167bc90 from 94 to
95 reverses the decoded SETE predicate. The static model then disagrees
on 216 entry, 216 liquidation and 432 return fields. Compiling a temporary
Rust copy with a finite-only Option filter loses exactly the 432 present
special prices while retaining the return field. Cargo's two unit and four
adversarial tests passed. make doctor and make verify passed on the base.
Run from the repository root with work/ available.

    make doctor
    make verify
    cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-position-integer/Cargo.toml --target-dir work/test02
    p=research/work-items/RE-015-node115-part-info-api-02-proof
    rustfmt +1.95.0 --edition 2021 --check "$p/driver.rs"
    python3 "$p/verify.py" >work/replay02.log
    cmp work/replay02.log "$p/offline.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log includes readelf -wf and -rW records, Capstone
bytes and operands, tool versions, input and output digests, raw rows and
both controls. Only locally compiled Rust was executed. The verifier builds
sequentially. Cargo covers lib.rs, while the direct rlib build includes
the separate position_json and clearinghouse_json units, actual grouped,
numeric, selection, tier, account and batch types plus margin range, leaf,
tree and risk scan dependencies. The probe constructs resolved Grouped
rows directly. The query, map/cache lookups, account folds and producer
arithmetic are outside this test.

## Static observations and interpretation

Seven actual FDE extents decode completely. Direct internal branch targets
land on instruction starts. At 0x2f06c05 and 0x2f06cbd the optional writer
receives offsets 0 and 16. Its zero byte branch writes little-endian null,
otherwise +8 reaches 0x2edf980. Offset 96 via 0x2f06c8f takes the direct
tail at 0x2ebfdea. The common writer loads the double and brackets the
escaped result with 0x22. Slot 0x64e5bd8 resolves to 0x44a61d0. Neither
the final zero trim nor the four-byte negative-zero comparison changes
these special texts. The escape table marks their bytes ordinary.

Using the prior precision-10 template interpretation, slot 0x64e0a78
leads through 0x1688740 to 0x167bc20. The exponent match selects the
fraction-zero bit as the index into signed offsets at 0x46d690. Index 0
sets CL=2 and subtracting two branches to the NaN slice with zero sign
length. Index 1 sets CL=3 and proceeds via sign selection to the inf
slice. The verifier derives masks, table targets, tags and texts from
the ELF. It models these selected branches and assumes normal formatting,
escaping and allocation. It does not emulate the full formatter or
establish that live positions can produce these words. Comparisons concern
three parsed JSON fields, with no wire layout or complete body claim.

The seed list was empty. Of the supplied starts, the seven listed leads
remain uncovered in the base catalogue. Exploratory rustc 1.95.0 -O
String trimming and Vec push sketches produced 285 vs 322 and 193 vs 227
bytes respectively, with different loop or growth code. No identity claim,
normalization, registerable candidate, registry edit or gate credit.
Full suite and integration remain with the reviewer.
