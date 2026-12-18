# RE-011 #3922 · RPC server release through two ownership paths

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. Component evm-rpc, base 46faef5808. Can one field layout reproduce
both the module constructor's cleanup and the shared request-poll release?
The [server glue](../RE-011-i3922-jsonrpsee-server-glue/) established the
outer offsets. This packet checks the drop paths down through the nested
lock prefix. All four extents are dependency glue. No gate change.

## Reproduce

From repository root with Python 3.12.3, pyelftools 0.33, rustc 1.95.0
(59807616e), binutils 2.42 and cached locked dependencies for
[batch 4](../RE-011-node115-evm-rpc-identity-batch-4/).

```sh
set -eu
d=research/work-items/RE-011-i3922-server-release
(cd "$d" && sha256sum -c MANIFEST.sha256)
export RAYON_NUM_THREADS=4
python3 -B "$d/rebuild.py" >work/server-release.log
cmp "$d/offline.log" work/server-release.log
for pair in 2deeea0:2deef48 2dff930:2dffa1b 5a8d150:5a8d2cb 5a54160:5a5424b; do
    objdump -d -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node
done
```

[rebuild.py](rebuild.py) gives the exact compiler commands, including the
upstream handle rlib, model rlib and allocator driver. Both use ThinLTO,
16 units, -O, overflow checks, v0 symbols and save-temps with linker=true.
The constructor path uses LLVM inline threshold 120 and the poll path
225. These are reproducible code generation choices. The original
crate partition and flags remain unknown. Use `--write` to emit records
and unplaced bytes and `--register` for the repository shard writer.

## Evidence

- Change types: non-ui
- Test results: Two builds per threshold reproduce every record, including all 31 LSDA site rows and matching normalized unwind records. Each rejects a short body, a flipped opcode and a missing relocation. The other threshold changes the two outer sizes to 316 and 231 bytes. Interchanging the nested tail destinations preserves the masked comparison but fails placement.
- Runtime logs: [Offline replay](offline.log), [raw comparison, call sites, hashes and bindings](records.json) and [three unplaced bodies](release.bin). Neither captured nor probe binary ran.
- Proof of change: Four full .eh_frame FDEs, 1,017 physical bytes. 836 raw equal, 809/809 equal outside 52 four-byte object relocations, all 1,017 equal after placement. The two 235-byte copies share one source offset. Three distinct bodies total 782 bytes.

| FDE start | End exclusive | Caller | Raw | Outside fields | Masked matches / same length |
|---|---|---|---:|---:|---:|
| 0x2deeea0 | 0x2deef48 | 0x2d0eb44 in 0x2d0ea50 | 134 | 132 | 1 / 124 |
| 0x2dff930 | 0x2dffa1b | 0x2deeef7 and 0x2deef35 | 187 | 187 | 2 / 265 |
| 0x5a8d150 | 0x5a8d2cb | 0x64e6eb8 from four paired polls | 318 | 303 | 1 / 122 |
| 0x5a54160 | 0x5a5424b | 0x5a8d211 and 0x5a8d290 | 197 | 187 | 2 / 265 |

## Observations

The constructor cleanup takes the allocation base directly. The poll
release loads it indirectly. Both skip a 16-byte header, decrement the
owner at payload +0x3d8, release three records at +0, decrement the
owner at +0x3e0 and release +0x78. Only the latter path also checks
the weak sentinel and decrements the weak count before conditionally
freeing 0x400 bytes. Each of the [four paired polls](../RE-011-i3922-paired-request-polls/)
has four calls through 0x64e6eb8. The replay reads all 16 displacements.

The first path calls 0x2ddf700 for three records. The second inlines
three byte-buffer releases and decrements at allocation offsets 0x28,
0x50 and 0x78, with 0x5a59450 and 0x5a42a90 on cleanup. The two 235-byte
copies free a prefix buffer, conditionally call through a pointer loaded
from +0x58, decrement +0x70 and +0x80, pass +0x90 to slot 0x64e1088 and
release +0xb8 on success and unwind. The latter calls resolve separately
to 0x2dd79c0 and 0x5a39fb0. Each PLT32 or GOTPCREL relocation uses its
object addend of -4. No other instruction, data or unwind bytes are masked.

## Interpretation and limits

Inner models the allocation header and Server payload. Client is a
placeholder for the nested lock state. Its prefix is a separate field.
A flat representation gave 229 bytes. Grouping the registry handle with
the prefix gave 235 bytes with the wrong panic landing pads. Separating
it yielded the observed cleanup order. The table model follows
[RE-008](../RE-008-node115-three-table-drop/) and the observer tail
adapts the MIT [foundation layout](../RE-001-node115-foundation-lock-observers/).
The tail is opaque at both sites. Its callees differ in size and their
equivalence is unproven. No credit here for those or other outgoing
helpers, database contents, lock registration, callbacks or allocator.
Handle identities, scalar gaps, enum values and callback ABI are model
choices. The dynamic dispatch target and its vtable remain unresolved.
This checks local placement and decoded unwind metadata, without whole
ELF layout, original symbol identities or component closure.
