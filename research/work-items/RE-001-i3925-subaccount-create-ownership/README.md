# RE-001 / RE-007 #3925 · Subaccount creation and label ownership

Vaults, Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `432db8c9373b55616a0158da5f6b7e5af638032c`. New code is MIT. Static only.

## What survives creation?

The [admission replay](../RE-001-node115-part-vaults-06-proof/README.md)
stopped at 0x366a889. The earlier [disassembly](../RE-001-node115-subaccount-admission-append/366a620.objdump.txt)
established a 64-byte append. This packet follows it through both output
allocations and tests the normal transition in `src/vaults/src/sub_account.rs`.

The call at ELF VA 0x285cbb8 resolves via 0x64e6a48 to the complete
[0x366a620, 0x366ac91) FDE. The verifier checks all 17 calls and the
exception table. On success it observes the following order.

1. At 0x366aa79 the child and master go to the reverse map at tracker+72.
   The check at 0x366aa7e branches on a previous value. The assertion
   string at 0x79d1f1 and Location at 0x6468aa8 identify
   `l1/src/sub_account.rs:75:13`. The forward entry calls at 0x366aa94
   and 0x366aa9e select the master's vector or supply an empty one.
2. At 0x366aab3 the string clone at 0x141e750 allocates by length.
   With a full vector, 0x366aad9 calls 0x43bbb80. The new capacity is
   the larger of four and twice the old capacity. Stores at 0x366aaf7
   through 0x366ab20 put the clone descriptor at +0, child at +24 and
   master at +44. The final 20 bytes come from the RDX input saved in
   R14 and copied at 0x366a9b8..0x366a9ce. This corrects the clock
   interpretation in the [handler notes](../RE-010-node115-sub-account-handlers/README.md).
   The clock is an input to address derivation.
3. At 0x366ab27 the vector length increases. The 64 bytes returned at
   output+8 retain the **original** capacity, pointer and length plus
   both addresses. The test gives the input 17 spare bytes. The stored
   copy has no spare capacity. Rust keeps the master implicit in the
   supplied per-master vector and explicit in the reverse index.

The [offline log](offline.log) records 160 normal cases, including 43
appends, and 283 of 333 creation instruction addresses reached. All 117
rejections preserved both indexes and the old rows. Columns of
`creation_append_115.tsv` are the zero-based derivation fixture index,
full vector flag, raw volume, reverse collision table size, label and
hex result tag. Synthetic rows isolate each branch and need not form a
complete historical tracker. Two clean release builds replay the table.

## Cleanup and limits

Redirecting control at each of 12 protected calls to its decoded landing
pad checks the releases and exception forwarding. A growth exception
drops the clone first (5 bytes), then the original (22 bytes). With the
modeled reverse insertion already complete, the caller leaves that entry
in place and the vector length unchanged. An empty label at the validation
pad causes no release. Two synthetic derivation failures verify all 112
bytes of error propagation. No such failure was observed from the actual
derivation. Together these traces reach 332 of 333 instructions, excluding
UD2 after the assertion. Eleven one-byte controls change the table, stride,
row and return offsets, length store or release branches. Each fails its
specific check.

The shared [derivation interpreter](../RE-001-node115-vaults-behavior-subaccount/verify.py)
follows the ABI encoder and hash. The creation verifier also follows the
label guard, string clone, growth and entry wrappers. Hash-table primitives,
allocation, lowercase conversion, libc operations, Once and unwind delivery
are modeled boundaries. These traces do not establish native exception
delivery, exact Unicode behavior or allocator equivalence. There is no
compiled window, masking, registration, denominator or gate credit. A
remaining question is how the index insertion at 0x3ece840 produces the
previous-value flag for the assertion.

## Replay

From the repository root with Python 3.12.3, GNU readelf 2.42 and Rust
1.95.0. Use `--write` only to regenerate the TSV. The log trims local paths.

```sh
p=research/work-items/RE-001-i3925-subaccount-create-ownership
python3 -Bu "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/vaults/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
