# RE-005 #3912 · Tagged pretty JSON for NetChildVaultPositions

Component `action-wire`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c7571fdad16640f50c6e88390b66b28d0e509279. This packet tests the
two-field writer called by the pretty JSON Action serializer. It claims one
relocation-qualified payload FDE. No gate change.

## Reproduce

Run from the repository root on Linux x86-64 with locked dependencies cached.
The driver and isolated dependency profile are derived from this lane's integer
packet. The build uses the existing RE-010 rmp0814 harness lock and repository
serde_json 1.0.154 source. The ELF reader and helper comparison come from
RE-005-i3912-tagged-order-arms. The builds only compile and inspect files.

```sh
d=research/work-items/RE-005-i3912-pretty-sets
bash "$d/build.sh" work/nets16c
bash "$d/build.sh" work/nets16d
python3 -B "$d/census.py" --builds work/nets16c work/nets16d
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use fresh build directories. Add `--write` to the dual comparison to regenerate
bodies.bin and census.json. Initial registration uses `python3 -B "$d/register.py"`
and `make catalogue` with the packet tracked. See offline.log for versions,
hashes and output. No captured or rebuilt executable is run.

## Evidence

All target addresses are ELF VAs. Within the FDE at 0x36aef70, the block at
0x36b0768 advances the payload pointer by eight. Its call at 0x36b07c7 targets
[0x46d7e00, 0x46d80cf), 719 bytes, FDE 0xef61ec. Both callers supply the
four strings Action, NetChildVaultPositions, type, NetChildVaultPositionsAction.
The last string is the wire tag, including the capital N and Action suffix.
The initial camelCase assumption failed the fourth pointer check. The Rust
variant now specifies the observed serialization name. census.json retains
both caller blocks, strings, symbol, field references and unwind bytes.

The payload calls 0x471ba50 with the struct name at 0x7db794 and field count
two. It uses 0x4713ba0 for childVaultAddresses (0x7da829) then assets (0x7da83c).
After the call to 0x463bf30 at +183, the caller tests RAX and branches out on
error. It advances the field pointer by 24 at +237. At +288 it calls 0x45f8db0
and immediately sets the formatter flag. The different treatment of errors
holds in both builds. The two BTreeSet projections with Address and u32 elements
are inferred from these boundaries and the ordered collection paths. Exact
source types, element behavior and general infallibility remain unproved.

## Implementation and comparison

Rust 1.95.0, ThinLTO, two codegen units, overflow checks enabled. Each set
uses a separate sequence function. The asset function shares a module with
the payload. Peer variants retain serializer specializations and receive no
credit. profile.py specializes a borrowed writer in a temporary source copy,
outlines key and integer formatting and inlines sequence operations. This is
a comparison profile, with no claim about the original source annotations.

Two independent builds produced identical object slices and comparison records.
642/719 bytes agree raw. All 639 bytes outside twenty four-byte ELF RELA operands
agree in both object and linked comparisons. No other mask. CIE and CFI match,
with no LSDA. Forced inlining of serialize_value keeps the same length but swaps
the load and the pointer advance at +232 through +240. The control fails all nine
bytes there. The verifier also rejects a short extent and flips one bit per byte.
For masked flips it requires a changed resolved destination. The positive check
binds actual operand targets separately, including the memcpy GLOB_DAT slot.

## Results and limitations

No helper or twin is registered here. The compiled and target lengths differ
for the address sequence (1571/1085), asset sequence (1335/1378), key writer
(522/520) and reserve (127/142). The 784-byte struct helper differs at +94
through +108, where a load moves across the indent and flag update. The syntax
and two panic helpers agree outside their own relocations. Nested calls, error
LSDA, source path metadata, external implementations, linked placement, data
and whole-ELF identity remain open. No vtable dispatch was identified in the
payload. Next isolate the iterator advances used by 0x45f8db0 and compare its
u32 formatting path with the outlined digits helper.
