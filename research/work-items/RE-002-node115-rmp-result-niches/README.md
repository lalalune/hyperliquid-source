# RE-002 · Rust Result cleanup with a MessagePack decoding error

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| 28 complete FDEs | Unmasked equal | Equal outside ELF relocations | Relocation-qualified | Raw exact |
| --- | ---: | ---: | ---: | ---: |
| [Earlier same-size candidates](../RE-002-i3929-harness-same-extent-wave2/) | 1,644 / 2,128 | 1,596 / 1,680 | 0 | 0 |
| [Recompiled Rust](src/main.rs) | 1,728 / 2,128 | 1,680 / 1,680 | 28 | 0 |

Every new byte is compiler output. The [source archive](bodies.bin)
concatenates three complete 76-byte STT_FUNC sections with their original
zero placeholders. No target address, predicted operand or linker output
enters it. All 112 RELA fields remain unresolved. The 48 coincidentally
equal bytes within those fields carry no placement claim.

## Why the earlier template failed

The original `Result<serde_json::Value, rmp_serde::decode::Error>`
candidate disagrees outside all four ELF operands at offsets 2, 46 and 47.
In the 28 measured functions the niche discriminator has low byte
1, 13 or 20, compared to 5 in the old candidate. The branch for an I/O
error passes the address of the field at offset 16. The earlier code
loads a word there.

Compile three anonymous payload layouts represented by Rust enums.
Each has an owning collection variant and respectively 1, 13 or 20 unit
variants. Taking the addresses of the payload and I/O destructors keeps
them callable out of line. Rust 1.95.0 ThinLTO generates matching
`core::ptr::drop_in_place` instances for 26, 1 and 1 FDEs. Use the
repository's [allocator ABI fixture](../RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs)
and the licensed vendored rmp-serde 1.3.0. The probe tests owned and
unit values, invalid input, empty and allocated strings, I/O and
other error variants. Only the probe's tests execute.

## Checks and limits

- Recheck all 28 original negative results and target digests. Preserve
  them under the original IDs as prior candidates. Require exact FDE
  boundaries and identical ELF relocation layout in each compiler object.
- Score all three compiler bodies against each FDE. Require one unique
  relocation-qualified candidate. Keep all 84 raw comparisons in the
  [report](comparison.json). Flip one bit at every literal position
  (1,680 checks), omit each field (112 checks) and shift each start in
  both directions (56 checks). Require all controls to fail qualification.
- For corroboration only, decode the target destinations after comparing
  the compiler bytes. All 28 jump tables dispatch to offsets 45, 45, 75,
  75, 75, 54 and 54, in agreement with the compiler's seven PC32 table
  entries. The 24 distinct payload destinations and shared I/O drop
  destination at `0x3025e80` start outside FDEs. Each deallocation uses
  GOT slot `0x64df4a0`. Those observations do not fill any code operand.

The reconstructed payloads are layout probes. There is no evidence here
of their original names, collection types, or JSON ownership. The
allocator fixture and nested drops have no independent equality claim.
All credit stays with the existing Rust core FDEs. The original package
graph and complete ELF match remain open.

## Reproduction

Use the vendored source tree and Rust 1.95.0. The [offline log](offline.log)
contains two separate locked builds, test output and static comparisons.
The verifier reads the authenticated ELF without executing it.

```sh
set -e
p=research/work-items/RE-002-node115-rmp-result-niches
(cd "$p" && sha256sum -c MANIFEST.sha256)
for pass in 1 2
do
  out=$(mktemp -d)
  python3 -B "$p/rebuild.py" --build-dir "$out"
  python3 -B "$p/rebuild.py" --objects "$out/target/release/deps"
done
```
