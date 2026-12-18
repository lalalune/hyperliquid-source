# RE-001 / #11388: resolve destructor zeroing order

- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: `375aeb7a680b955d7e2fa2a18e270c2dd7e7dec9`.
- Scope: only the four residual non-relocation bytes in the exact FDE
  `0x2e8ac00..0x2e8afb9` (953 bytes). No new function, window, catalogue credit,
  or acceptance-gate claim.
- Claim status: static target authentication, two independently compiled Rust
  1.95.0 object comparisons, the existing relocation/LSDA/operand comparator,
  and static negative controls. No captured or generated code was executed.

## Result

The residual is a genuine **independent-zeroing instruction-order/codegen-context
difference**, not an unresolved semantic mismatch. Current main already contains
and registers a complete relocation-qualified match, so the earlier 949/953
near match is superseded rather than repaired.

Two fresh Rust 1.95.0 objects with compatible non-dropping 32-byte value layouts
emit opposite orders at body `0x15e..0x163`:

```text
target and current Option<(u64,u64,u64)> object:
  31 c0 45 31 e4    xor eax,eax; xor r12d,r12d

SocketAddr object:
  45 31 e4 31 c0    xor r12d,r12d; xor eax,eax
```

The current object is the existing `l1map_copies_string` specialization
`drop_in_place<BTreeMap<String, Option<(u64,u64,u64)>>>`. Its fresh 953-byte body
has SHA-256 `3637fe3ef65e678f597c68f0a9bc35f23eb3ce9c055f617cde84ac61213cea38`
and **zero non-relocation differences** from the target. The unchanged
`model.rs`/`stub.c` SocketAddr probe has body SHA-256
`ff15ba9febbe90353cb70e90b830221e8e2a469028664adac4b6145e18f93c83`; its only
non-relocation differences remain `0x15e`, `0x15f`, `0x160`, and `0x162`.
Both objects have the same eight relocation sites, kinds, and widths. Their raw
constant-relocation addends are retained separately; the existing comparator,
rather than raw addend equality, validates the resolved referents.

This does **not** prove that the private source value type is uniquely
`Option<(u64,u64,u64)>` or `SocketAddr`. Both are layout stand-ins. A metadata-only
compile establishes that both are 32 bytes and need no drop; `SocketAddr` has
alignment 4 while `Option<(u64,u64,u64)>` has alignment 8. The map's `String` key
has alignment 8, so this value-alignment difference does not change the compared
node allocation layout. The rejected preliminary SocketAddr alignment-8
assertion and other development failures remain in `replay.log`.

## Existing comparator and target evidence

The replay authenticates the full target and exact FDE, rebuilds only
`l1map_copies_string` offline, and invokes the existing comparator directly:

```python
body, operands = ops.compare(
    ops.insert.Target(), 0x2E8AC00, *ops.describe(entry)
)
```

This checks every byte outside actual relocation fields, the complete target
LSDA, every relocation operand, and referenced constants. The fresh result is
compared with record 105 in
`research/work-items/RE-001-node115-alt-l1map-ops/records.json` and with
registered window `node115-alt-l1map-ops-2e8ac00` in
`research/byte-windows/dep-rust-core-02.json`.

The target body SHA-256 is
`1a4930f8070b161b735c97bb30ab3ddb8e11b7d8d9f926ff3b2c9f8066eb85ff`.
The exception table is `ffff0110009b0700009b070db70700a807110000`.
Relocations begin at body offsets `0x37`, `0x315`, `0x36f`, `0x397`, `0x39e`,
`0x3a4`, `0x3ad`, and `0x3b3`. The comparator resolves allocator GOT
`0x64df4a0 -> 0x635de30`, Locations `0x645ba48` (`navigate.rs:600:48`) and
`0x645ba78` (`navigate.rs:198:39`), and unwrap GOT
`0x64df830 -> 0x1680c10`. `observations.json` retains all raw differences,
relocation records, resolved operands, hashes, and tool versions.

## Why the orders converge

The replay parses exactly two 32-bit XOR-zero instructions in either order and
checks the resulting static state signature:

- `RAX = 0` and `R12 = 0`: 32-bit writes zero-extend into independent 64-bit
  registers;
- `CF=OF=0`, `SF=0`, `ZF=1`, and `PF=1`; AF is undefined after either order;
- the following `movzwl` at body `0x163` leaves flags unchanged;
- `cmp r12,rcx` at body `0x16a` replaces flags before the following `jb`;
- the first downstream `R12` read is that comparison at `0x16a`;
- excluding architecturally inert padding NOPs, the first downstream `RAX` read
  is `lea r12,[rax+1]` at `0x190`;
- every byte in `0x163..0x315`, through the byte before the next relocation,
  is identical in the target and both source objects.

The five negative controls reject changing `31 c0` to `31 c9` (`ECX` instead of
`EAX`), changing `45 31 e4` to `45 31 ed` (`R13D` instead of `R12D`), substituting
`b0 01` (nonzero `AL=1`), truncating the pair, and changing the first relocation
referent from allocator slot `0x64df4a0` to `0x64df4a4`. The relocation control
passes the mutated target body through `ops.insert.resolve` and requires rejection.
These are parser and static state-signature checks, not target execution or emulation.

## Deterministic offline reproduction

From the repository root on Linux x86-64:

```sh
CARGO_NET_OFFLINE=true python3 -B \
  research/work-items/RE-001-i11388-kimi-zero-order/replay.py
(cd research/work-items/RE-001-i11388-kimi-zero-order && sha256sum -c MANIFEST.sha256)
git diff --check
```

Each replay creates a temporary packet-local build directory, builds the current
Cargo probe offline with `--locked --offline`, compiles and links the SocketAddr
model twice with ThinLTO, one codegen unit and `--emit-relocs`, compiles
`layout.rs` to metadata only, and removes the temporary directory. Two entire
SocketAddr linked files must be identical; their recorded SHA-256 is
`eda18844de8d137741cd5ccda5ed9bc4052cf53d2803a2bcf6a2e69056672973`.
The current linked probe SHA-256 is
`b53c672af1869884a4f23c4af64e358b8d353913b66c0150b047a734ada5c504`.
`--record` regenerates observations only after explicit review. The original
two-object packet was recorded once and verified in two independent fresh-build
runs. The updated resolver control was rerun independently and retained in
`replay.log`; no fresh two-object rebuild is claimed for this correction.

## Validation and limitations

The existing ops replay reproduced 68 functions, 298 windows, 103,342 bytes and
1,671 relocation fields; all six focused unit tests passed. `make reproduce` and
`make verify` passed, with the final run verifying 11,129 evidence-packet manifests
and 82,512 entries. `make catalogue-check` failed on pre-existing stale generated output:
regeneration changed six tracked files but only added unrelated risk source
listings, with no reference to this packet. All six were restored byte-for-byte;
no generated catalogue change is included. Exact output is retained in
`validation.log`; replay output, including preserved development failures,
both original verification passes and the focused resolver control, is in `replay.log`.

The unbounded 3,366-file full `make test` is not run or claimed. No registry,
generated catalogue, PR #11485, submodule, imported artifact, or prior evidence
packet is changed.

This packet resolves only the residual zeroing-order question. It does not prove
private source-level value-type identity, production build flags, caller or
connector equivalence, whole-node equivalence, or any full-scope acceptance gate.
Issue #11388's broader reconstruction remains open.
