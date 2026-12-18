# RE-009 #3923 · Begin-block traversal of mutable 288-byte entries

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base f9c2f9dc7acbb781043a0f96b6fa345832d2c1f2.
Which recursive bridge in the [ABCI inventory](../RE-009-node115-abci-mapped-inventory/inventory.tsv)
runs the same callback as the inner loop of 0x5b35340?
This is a Rayon dependency allocated to abci by the begin-block caller.
The book operations themselves remain outside this comparison.

## Evidence

All coordinates are ELF VAs with exclusive ends. [census.json](census.json)
records two routes including raw instructions, extents and the selected
object comparison. In 0x54b66b0 the calls at 0x54b87ff and 0x54b880a
select different drivers. Each driver uses one worker on split and one
callback on serial iteration. The worker jumps to its join closure, which
itself refers to the same worker and callback. The join can call a StackJob
that calls back into the bridge. The callbacks lead to separate
[user-removal sites](../RE-006-user-remove-4ddf270/README.md).

| Role | Selected | Excluded |
|---|---|---|
| Driver | 0x5b35340 | 0x5b34420 |
| Worker | 0x59eeab0 | 0x59eef80 |
| Join | 0x59e5780 | 0x59e65e0 |
| StackJob | 0x5445e40 | 0x5446370 |
| Bridge | 0x5b34c40 | 0x5b3ad50 |
| Callback | 0x5942dc0 | 0x5943f40 |
| Removal call target | 0x4de1240 | 0x4de3340 |

In 0x5b34c40..0x5b34d87 the half-length comparison at +0x1a
selects a possible split. The serial path at +0x1f skips an empty
slice, multiplies the length by 32 and then nine, and passes a local
address in rdi and the entry in rsi at +0x46. It steps by 0x120.
The split path accounts for migration and worker count. At +0xbc
subtracting the midpoint from the producer length can borrow, reaching
the panic at +0x12e. The nine message bytes agree. The Location at
0x64bcc08 agrees by crate-relative path rayon/src/slice/mod.rs and
line 984 column 40. Absolute build prefixes differ.

## Implementation and comparison

[visit.rs](visit.rs) models a mutable parallel slice with a non-inlined
visitor. Entry is a layout stand-in. The scratch argument models the
local address only. Its size and type are unknown. The external operation
is deliberately unresolved and this static archive is never executed.
The 327-byte STT_FUNC and target FDE agree in 303 raw bytes and in all
299 bytes outside seven four-byte object relocations. All addends are
-4. Bindings cover three PLT32 calls, two GOTPCREL calls with RELATIVE
addends and two PC32 data references. Re-encoding observed destinations
checks placement only. CFI agrees, with no LSDA. Of the direct and indirect
children, only global_registry and panic_fmt qualify in this build.
The visitor, TLS accessor and worker bodies remain open.

Two builds reproduce [bodies.bin](bodies.bin) and the records exactly.
The census of equal-length FDEs returns precisely the pair above. Only
the first is proposed for registration. Swapping either differing
destination passes masked comparison and fails placement. The controls
flip one bit at every position and reject all 327 changes after placement.
A 296-byte entry produces 326 bytes and fails. See [offline.log](offline.log).
No whole-ELF, vtable or acceptance gate claim. Next isolate the inlining
of the 512-byte outer loop at 0x5b35340.

## Reproduce

From the repository root on Linux x86-64 use the locked offline dependencies
of [row-lists](../RE-009-abci-row-lists/README.md), including Rayon 1.10.0.
The verifier uses rustc +1.95.0, edition 2024, opt-level 3, overflow checks,
eight codegen units, PIE, ThinLTO, staticlib and saved object files.

```sh
d=research/work-items/RE-009-abci-begin-visit
rustfmt +1.95.0 --edition 2024 --check "$d/visit.rs"
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/visit25fresh.log
cmp "$d/offline.log" work/visit25fresh.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

On a base without this window use `bash "$d/register.sh"` and
`make catalogue` to add the single dependency.
