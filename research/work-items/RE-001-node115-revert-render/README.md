# RE-001 #3929 · Rendering the revert payload before RPC prefix removal

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d2a4ab1a052aff96b82fdd1808de50363eeac08e. S3 index 120702, foundation
allocation, vendored-crates. This resolves the render call previously
modeled as opaque in the [RPC boundary probe](../RE-002-node115-dep-forks-reth-rpc-server-types-proof/README.md).

## Reproduce

Run at repository root with Linux x86-64, rustc 1.95.0 (59807616e),
Python 3.12.3, pyelftools 0.33, Capstone 5.0.7 and the locked allocator
dependencies available locally. The Alloy sources come from the existing
[batch 6 harness](../RE-011-node115-evm-identity-batch-6/harness/).
If needed, fetch only the allocator harness lock using
`cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-secp-global-contexts/Cargo.toml`.

```sh
p=research/work-items/RE-001-node115-revert-render
for d in work/i5reason-render-a work/i5reason-render-b; do
  python3 -B "$p/replay.py" --check "$d" > "$d.log"
  diff -u "$p/offline.log" "$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initially --record on the first build and --register on the second, then
make catalogue. The probe takes the address of the public alloy-sol-types
1.6.1 GenericRevertReason::to_string with tikv-jemallocator 0.6.0.
The checker uses -O, overflow checks, one codegen unit, ThinLTO and saved
objects. The linker is replaced by true. No probe or captured code runs.

## Evidence

The caller at 0x5bd84e0..0x5bd866a passes output at rsp+56 and reason at
rsp+16 to the direct call at 0x5bd856e. The full callee FDE and compiler
symbol span 461 bytes at 0x5bd9580..0x5bd974d. These are ELF VAs with
exclusive ends. The 40-byte LSDA at 0x3fcbd4 agrees in full.

Tag zero copies the raw string (length at +24, pointer at +16) with
an empty fast path. Tag one writes the eight bytes `revert: ` followed
by the reason, using `<empty>` at 0x45ac3c when the reason length is zero.
Tag two calls through 0x64dfc00 to 0x1453330, whose first writer receives
`panic: ` at 0x45ab4e. The failure branch references
alloc/src/string.rs at 2916,14. These behaviors explain the subsequent
prefix handling in the caller. The exact original dependency version
remains inferred.

In the same build the compiler supplies the data layouts and absolute
relocations for two vtables. The replay checks their target RELATIVE
entries and independently compares each linked method's complete text
outside its own object fields.

| table | offset | compiled role | target |
| --- | ---: | --- | --- |
| 0x64bed28 | 0 | drop String | 0x5bd99a0 |
| 0x64bed28 | 24 | write_str | 0x5bd8fa0 |
| 0x64bed28 | 32 | write_char | 0x5bd8e90 |
| 0x64bed28 | 40 | write_fmt | 0x5bd9980 |
| 0x64bedb8 | 24 | fmt::Error Debug | 0x5bd8e70 |

These roles are specific to these references. For example the existing
window for 0x5bd99a0 labels the same body as a serde_json destructor.
This packet leaves that entry unchanged. It also checks the common
111-byte reserve helper at 0x5bdac70.

## Results and limits

Two independent builds agree with [render.bin](render.bin), the unmodified
sections in [records.json](records.json) order. One new relocation-qualified
window, 416/461 bytes raw and 401/401 outside 15 four-byte PC32, GOTPCREL
and PLT32 fields. The six supporting helpers are already registered and
receive no additional credit. [offline.log](offline.log) includes raw
differences and rejection of a flipped opcode, shortened extent and
each changed displacement for every compared body.

Four and sixteen codegen units produced 483 bytes. Substituting
GenericRevertReason::decode for to_string in the probe produced 1,206
bytes at one unit and 1,404 at four or sixteen against the adjacent
1,392-byte 0x5bd9010. That decoder remains open. Also open are full
Panic Display and grow helper closure, shared library implementation,
CFI and linked layout. No gate change. Next isolate the decoder's
error constructor and compare its two word calls with the
[offset packet](../RE-001-node115-solidity-offset/README.md).
