# RE-010 #3912 · The five callees of the ww and xx validators

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and independent Rust tests on base 2e673141fea. No node execution.

## Which map gets dropped on each rejection?

The [vote paths](../RE-010-i3912-token-flags-115/) lead from the two
selectors to three 963-byte validator FDEs. Their field offsets below
are relative to the start of each FDE. Addresses are ELF VAs.

| Field | Role | 0x28faf90 | 0x53c3c00 | 0x53c3830 |
| ---: | --- | --- | --- | --- |
| 210 | Fallible collection | 0x2784600 | 0x50faf90 | 0x50f9f80 |
| 602, 855 | Ring search | 0x24c9340 | 0x57f56b0 | 0x57f56b0 |
| 807 | Tree iterator advance | 0x24441a0 | 0x51db260 | 0x51db260 |
| 908 | Tree drop | 0x246f370 | 0x524d1a0 | 0x524d1a0 |
| 945 | Map drop on unwind | 0x29339b0 | 0x53dcf80 | 0x53dcf80 |

Length rejection consumes the **input** tree. The loop at +0x320
calls dying_next until the returned pointer is null, then writes 0x158
and the length at +32. After collection, a reserved key writes 0xfa.
The tree path drops the **output** tree directly. The landing pad at
+0x3aa calls map drop and resumes unwinding. Map drop tail-jumps to
the same tree destructor that the validator and collector call.

[checked.rs](checked.rs) adapts the MIT [row iterator](../RE-001-node115-checked-bool-collect/)
and [map construction](../RE-001-node115-l1map-from-vec/) probes. It
uses different key types of the same width before and after checking.
The original types and enum definitions are unknown. The error model
reserves the observed tag and detail locations. Tests never read an
unwritten detail. The semantic implementation remains in
[check_token_flags](../../../src/exchange/src/global_actions.rs).

## Evidence

Change types: non-ui

Test results: Two clean offline builds reproduced [records.json](records.json)
with Rust 1.95.0 and five codegen units. Three tests passed in each
configuration. They exercise layout, both storage forms, flags, empty
maps, lengths 10 and 11, zero, the optional reserved token and the
unsigned limit. The build uses the locked delayed-action workspace for
the allocator rlib alone. The two object builds stop before linking.
Only the separate Rust tests use the system allocator and run.

Proof of change: [check.py](check.py) resolves the parent relocations
to their own compiled symbols. It verifies each complete helper FDE,
including the unwind record, and checks outgoing destinations. Both
profiles use the same Rust source. Inlining the vector constructor
reproduces the 315-byte collector. Inlining the FromIterator adapter
instead reproduces the two 324-byte collectors.

| Helper | Raw equal / size for first column | Raw equal / size for either other column | Equal outside fields |
| --- | ---: | ---: | ---: |
| Collector | 292/315 | 298/324 | 291 or 296 |
| Search | 289/289 | 289/289 | 289 |
| Tree advance | 802/834 | 802/834 | 802 |
| Tree drop | 707/730 | 706/730 | 706 |
| Map drop | 31/39 | 31/39 | 31 |

Runtime logs: [offline.log](offline.log) includes all six dispatch arms,
the tree panic locations in navigate.rs, and 27, 28 and 28 rejected
mutations. Each run flips the first byte of each helper and a byte
of each outward displacement separately. Shared callees recur across
runs. Records contain original object hex and raw difference offsets.
Only four-byte PC32, PLT32 and GOTPCREL fields with addend -4 are
excluded. No field is filled. Parent correspondence rows give object
offset, target offset, symbol and target address. The two sides
have different instruction layouts.

## Remaining differences

Both validator builds are 945 bytes with a 0x110 stack allocation.
The target allocates 0x158 bytes. The probe keeps the map discriminant
in a register across checks and lays out the tree loop differently.
Calling the probe through a wrapper produced 942 bytes. Compiling the
probe as a separate rlib with five units gave collectors of 316 and
325 bytes. These alternatives did not resolve the parent mismatch.

The collector's deeper calls still differ in this build. FromIterator
is 622 versus 517 bytes, the separate vector collector 640 versus 607,
the vector constructor 545 versus 439 and residual drop 366 versus
755. The [separate collector proof](../RE-001-node115-checked-bool-collect/)
does not transfer to these objects. Runtime library bodies and the
linked ELF remain open. No new inventory window or milestone is claimed.

## Reproduction from repository root

Use an unused output directory under work.

```sh
p=research/work-items/RE-010-i3912-token-validator-callees-115
out=work/token-validator-replay
bash "$p/build.sh" "$out"
python3 "$p/check.py" "$out"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
