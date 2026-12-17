# RE-012 — Which gossip startup errors release owned memory?

Component `node-runtime`, Linux x86-64 node #115. The input is
`artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
All addresses below are linked hexadecimal VAs with exclusive ends.

## Evidence

Change types: non-ui

Proof of change: the [startup comparison](../RE-012-node115-gossip-startup-roots/)
left both the drop helper at 2aaf620 and the inline unwind at 2cbfc76
unresolved. [records.json](records.json) contains 10 FDE extents, file
offsets and hashes, raw cleanup and rebuilt bytes, 68 names, both signed
dispatches per enum, cross-references, relocation targets, raw differences
and the complete conditional release matrix. The recovered six outer
templates also correct both EVM KVS messages in
[the runtime](../../../src/node-runtime/src/error.rs). The
[tests](../../../src/node-runtime/tests/gossip_startup.rs) check empty
and nonempty UTF-8 details, braces, newlines and distinct path and error
arguments. The other projected fields do not change the public error API.

Test results and runtime logs: [validation.txt](validation.txt) contains
two equal compiler object hashes, the three-way trace check, corruption
controls and rebuilt Rust test output. Linux x86-64, rustc 1.95.0,
Python 3.14.10, Capstone 5.0.7. This is offline work. The original ELF
was parsed as data. No captured code, chain, keys or external connections
were used. No hosted CI or container result is claimed.

## Reproduce

In the repository root, use an empty directory for the build. The locked
Cargo input builds the allocator dependency. The script compiles the
layout library and the ThinLTO panic root separately with rustc, retaining
the actual relocatable objects. The recorded run reused the same locked
release dependency directory from the allocator probe via DEPS_DIR.
Omit that variable to build the dependency from the supplied lockfile.

```bash
set -eu
p=research/work-items/RE-012-node115-gossip-error-ownership
d=work/runtime-gossip-115
bash "$p/build.sh" "$d/ownership"
python3 -B "$p/verify.py" "$d"/ownership/{first,second}/startup.startup.*.o
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations

The call at 2af656c reaches 2aaf620..2aaf6f5. The other panic at
2cbfc40..2cbfd05 has its cleanup inline. Both paths use the first byte.
Values below 46 select the outer Consensus arm, index 3. Otherwise the
outer index is the byte minus 46. The inner byte is unchanged. This agrees
with the 22 signed words at 9287d4 and 92882c relative to each table.
The outer Debug arm at 564a8e6 calls 5a2c270 at 564a940. The Display arm
at 564af94 refers to 5a2ee40, which dereferences the argument and dispatches
through 64ebf90 to 5aa86a0. The nested Debug and Display tables at 938e30
and 939df0 each resolve to 46 instruction starts. Debug name lengths
include the shared jump tails.

| Selected variant | Decimal index | Release offsets in bytes |
| --- | --- | --- |
| Gossip, GossipRpc | outer 0, 1 | 8 |
| EvmKvsRead, EvmKvsWrite, MissingConfigFln | outer 16, 17, 18 | 8 |
| InvalidConfigFln | outer 19 | 8 then 32 |
| Consensus Equivocation | inner 16 | 8 then 32 |
| Consensus RpcPeer, RpcRequest | inner 19, 32 | 8 |
| All other valid indices | | None |

The helper uses 20 signed words at 6037cc and an unsigned upper bound.
The inline copy uses a bit test against 70003 and separate branches for
3 and 19. A zero capacity suppresses only its own call. Each release
passes the next word as pointer, capacity as size and zero as flags via
64df4a0 to 635de30. The six outer and three nested owned variants use
the same formatter at 4f0df50. Nested literal addresses are 43b0cd,
4433fa and 44dcc3. These loads, lengths and formatting calls support
the String interpretation. The other payloads in [error.rs](error.rs)
are layout inferences. Widths and field names alone cannot identify
every Rust type. The probe only formats the two file errors.

## Implementation and limits

The static evaluator follows Capstone-decoded branches from the helper
entry and both landing pads. It records allocator arguments and checks
the exception passed to resume. It treats stack adjustment as irrelevant
to those observations and never executes the allocator. The source table
comes from 20 PC32 addends with the per-entry offset removed. In the
retained cases each row starts with the raw tag and capacity bit mask,
then the released field indices. The matrix uses 46 inner values and
21 other outer values, excluding raw 49 (the unused outer Consensus
encoding) and success byte 68. Four zero/nonzero combinations per tag
give 268 cases per body. The controls change all 20 native jump table
entries separately, seven mask bits, three nested tests and one allocator
displacement.

The compiler generated a jump table and merged both two-string arms.
The native panic uses a bit test. Rebuilt length 187 bytes, target 197.
No normalization or byte credit. The earlier single-crate build also
produced 187 bytes with a local Display address. Size optimization gave
181 bytes and disabling jump tables gave 220. A second drop root
outlined a 133-byte helper against 213 native bytes. None is an
instruction match. The comparison does not establish the exception
tables, panic helper, allocator implementation, all formatting helpers,
non-owned payloads or whole-crate identity. No gate is requested.
The next question is which other consumers rely on the nested payloads
before reaching these cleanup arms.
