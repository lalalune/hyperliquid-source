# RE-002 · JSON Result payload cleanup sites

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Classify 43 additional 123-byte core::ptr::drop_in_place instances.
[Wave 13](../RE-002-node115-rmp-serde-json-monomorph-census/) library
unit 01 section 2570 supplies the Result probe with SDrop8 and JSON
Error alternatives. SDrop8 is a test type. The payload types in node
#115 are unknown. The [43 windows](windows.json) receive rust-core
credit only.

## Independent placement

Exclude all 46 candidate intervals together, including three controls.
Each has a different external caller. Decode each caller from its FDE
start and verify a direct edge to the measured method. In that caller
find the following instruction sequence.

```text
test
je
lea
call rel32
mov or movabs
mov
jmp
```

The direct call in this pattern identifies the candidate payload
cleanup. There are 48 sites naming exactly one distinct target per
caller. The [comparison](linked-comparison.json) retains the sites
and surrounding operands. The common instruction sequence is an
inference about this compiler output. The subsequent byte and
exception table checks test it independently.

Use the [external slots](../RE-002-node115-thinlto-external-slots-link/)
for deallocation and unwind resume. Link library unit 00 section 417
over all eligible 206-byte FDEs. There are 77 complete I/O cleanup
matches. Resolve the payload and I/O fields at offsets 60 and 69,
using the caller's candidate and the nearest I/O method respectively.
Require no tie. The 94 external witnesses receive no credit.

## Results and negative evidence

Of the 46 exact code comparisons, three have mismatching exception
tables at 0x3f1b650, 0x3f219a0 and 0x3f25bd0. The probe includes
an initial call-site range absent in the target, giving 16 bytes
against 12. Preserve their linked code and both exception tables in
`placement_evidence.rejected_unwind` and exclude all three from totals.

For the remaining 43 windows, 4,343 compiler bytes agree initially.
Resolving 129 PLT32 and 129 GOTPCREL fields yields **5,289 of 5,289
bytes** without masks. Each CIE and FDE matches, as do 688 exception
table bytes. One-byte start shifts and individual source byte
perturbations fail comparison or invalidate an operand. Moving each
binding by eight yields 265 differences in 258 trials. All 15,867
alternate bindings fail with 56,663 byte differences.

## Offline replay

Use Rust 1.95.0, Capstone 5.0.7 and Python 3.14 with the Wave 13 lock
cached.

```sh
set -e
p=research/work-items/RE-002-node115-json-result-payload-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
python3 -B "$p/rebuild.py" --objects "$d/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two separate compiler roots.
Neither probe nor captured binary was executed. Other cleanup
specializations, data placement and whole-ELF equivalence stay open.
