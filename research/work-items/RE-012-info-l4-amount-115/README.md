# RE-012 #3921 · L4 named order amount fields

Info API on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 99f11fb897. Static ELF VAs with exclusive ends.
One vendored rmp-serde specialization. No gate change.

## Evidence

At 0x25ddd55 and 0x25dde22 in 0x25ddab0, the writer receives
triggerPx from +128 and origSz from +136 in XMM0. Both 29-byte
argument sequences and five-byte calls match after placing the
key and function references. The literals agree byte for byte.
The compiled calls at +0x300 and +0x3cd name a single function.
The full 1,157-byte caller differs from the 1,142-byte target.

The complete FDE at 0x260f230..0x260f307 checks writer byte +11,
conditionally writes the key and separately writes a formatted value.
A failed key write skips formatting. Both write_str calls use 0x25e8750.
Slot 0x64e5bd8 resolves to 0x44a61d0, the
[quoted amount formatter](../RE-012-info-amount-chain-115/).
The normal and unwinding paths both use sized release via
0x64df4a0 to 0x635de30 when the capacity word is nonzero.
The last call goes to _Unwind_Resume at 0x63f0a50.

## Comparison

The [timestamp projection](../RE-012-info-l4-timestamp-115/) emitted
345 bytes for this writer. Replacing to_string with the existing MIT
formatter, dropping its export attribute in the harness, gives a 215-byte
STT_FUNC. The raw count is 191/215. Only six PLT32 and GOTPCREL
operands receive destination minus field VA minus four. All bytes then
agree. This is the only masked match among 84 single-start FDEs of this
length. Every single non-field flip and every shifted destination fails.
The other writer differs only at +17 before placement, testing +27.
Its string destinations also differ.

[census.json](census.json) includes the full 56-byte FDE at 0x1123a18,
32-byte CIE at 0x103d604 and 20-byte exception table at 0x2295b4.
These agree after frame placement. The five-unit build emits 1,112
bytes for write_str versus 1,184 on the node. No helper or caller
credit. No vtable operand identified. The inferred Price type and
integrated allocator, helper and data identity remain open. Next
check whether separating the formatter into a different crate
reproduces the named caller's first amount field.

## Reproduce

From the repository root with the timestamp packet's locked dependencies
cached, Linux x86-64, fresh output directories. Skip the first loop when
the timestamp builds already exist. Cargo release settings include ThinLTO,
overflow checks and five RMP units. No probe or capture is executed.
[offline.log](offline.log) records the versions, object hashes and
both comparisons.

```bash
set -eu
p=research/work-items/RE-012-info-l4-amount-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
for x in A B; do bash research/work-items/RE-012-info-l4-timestamp-115/build.sh "work/i156/$x"; done
for x in A B; do bash "$p/build.sh" "work/i156/$x"; done
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import platform,capstone,elftools;print(platform.system(), platform.machine(), platform.python_version(), capstone.__version__, elftools.__version__)'
sha256sum artifacts/node/115/hl-node
for x in A B; do
 d=work/i156/$x
 python3 -B "$p/census.py" "$d"
 (cd "$d" && sha256sum amount/*.o)
done
for f in work/i156/A/amount/*.o; do
 cmp "$f" "work/i156/B/${f#work/i156/A/}"
done
echo "All five RMP objects agree."
```

Registration uses `python3 -B "$p/census.py" work/i156/A --register`
and `make catalogue`.
