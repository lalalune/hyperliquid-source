# RE-012 #3921 · How does userFees populate stakingDiscountTiers?

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis on source base feaa4e91e0. Addresses are linked VAs,
ends exclusive. No captured executable or probe was run.

## Read and write paths

At 0x2a41fa9 and 0x2a420ee the reader calls 0x297b000. At 0x297b125
the indirect call uses 0x64e6da0, bound by R_X86_64_RELATIVE to
0x2ed6590. This conversion loads a pointer and count at +56 and +64
in the input. It multiplies the count by 16 and constructs an iterator
with a leading tag of one and 16 zero bytes at 0x2ed6816..0x2ed682d.
It calls 0x2ee5bc0 at 0x2ed684a and stores the vector at output +48.

The serializer independently identifies this result. The call at
0x2f011c3 reaches 0x2ef9110 then 0x2ed6f70. The feeSchedule key at
0x641bc1 goes through 0x2ebae50 to 0x2ed7210. The +48 field reaches
0x2ed9000 with key stakingDiscountTiers at 0x641c6d. The array
writer 0x2ec0950 advances by 16. Its element writer 0x2ed6910 uses
bpsOfMaxSupply and discount at offsets zero and eight respectively.
[census.json](census.json) retains these instructions and FDEs.

## Rebuild and controls

[rows.rs](rows.rs) models a single zero pair chained with mapped pairs.
The names and f64 types are inferred. The prefix test at collector
+0x105 and copy at +0x111 precede the empty input check at +0x126.
The remaining byte count is compared with 192 at +0x13c. The reserve
call at +0x260 requests 16-byte elements aligned to eight. Empty input
in this caller therefore contributes the leading pair alone.

The alloc Vec collector at 0x2ee5bc0..0x2ee5e63 matches 653/675
raw bytes and all 675 after applying only six four-byte ELF fields
as S + A - P. Only this FDE matched outside those fields among 60
same-length single-start candidates. Shifting reserve by one or
flipping the first opcode fails placement. The LSDA sites agree.
Object CFI has four additional trailing zero bytes. The Tiers drop
0x2ed8e80, reserve 0x2ef3770 and grow 0x2ef3680 place separately
without credit. Slot bindings are retained. Runtime implementations,
linked unwind pointers and whole-component identity remain open.

The caller remains unregistered. Its object measures 890 bytes vs
888 at 0x2ed6590..0x2ed6908. After checking data including 1e6,
calls and instruction order, the zero store uses xorpd and movupd
vs xorps and movups. A cleanup branch also selects the other copy
of the resume tail. Omitting the prefix produces 1011 bytes and
loses the collector edge. The non-staking fields are layout probes,
including opaque input words. No original type or gate claim.

## Reproduce

Use fresh directories with the cached lockfile dependencies from repo
root. [build.sh](build.sh) uses opt-level 3, overflow checks, 16 rlib
codegen units and five for ThinLTO with rustc 1.95.0. [offline.log](offline.log)
records versions, object hashes and both comparisons.

```sh
set -eu
p=research/work-items/RE-012-info-staking-discount-tiers-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/rows.rs"
for d in work/i33I work/i33J; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c rows.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i33I/rows.sha256 work/i33J/rows.sha256
```
