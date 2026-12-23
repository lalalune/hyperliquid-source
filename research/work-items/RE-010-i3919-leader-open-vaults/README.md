# RE-010 #3919 · open vaults a user leads, 0x5b743c0

- Component ID: exchange (issue #3919).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Static ELF reads and offline rustc 1.95.0 builds only; the node was not executed.
- Claim status: one complete FDE is relocation-qualified (all non-relocation bytes equal). Names and value types are inferences.
- Scope: the body 0x5b743c0..0x5b74850 and its LSDA call-site rows. Callee bodies and CIE/CFI are not compared.

## Evidence

The function is called by both approve_agent copies of
[RE-010-i3919-approve-agent](../RE-010-i3919-approve-agent/README.md) (0x560b9f0, 0x560c770) on success.

| FDE | Raw equal | Relocation bytes | Non-relocation equal | LSDA rows |
|---|---:|---:|---:|---:|
| 0x5b743c0..0x5b74850 | 1,117/1,168 | 64 | 1,104/1,104 | 8/8 |

Decoded behaviour: iterate a map that is either a ring of 0xd0-byte rows or a B-tree from 20-byte addresses to values of the
same rows. For each value whose address at row +0xa0 equals the user and whose flag at row +0xb4 is clear, clone the string at row
+0x20 and append it with the row's key to a vector of 0x30-byte elements (first allocation: four elements).

Observed: offsets, strides, the comparison, the flag test, the allocation sizes and the call targets.
Inferred: that the rows are vaults, the address is the leader, the flag means closed and the string is the name.
Unknown: every other field of the row (plain words in the model).

## Implementation and comparison

[probe/](probe/) is an MIT Cargo workspace: `base` (jemalloc as the global allocator) and `vaults` (the model). Build: rustc
1.95.0, opt-level 3, overflow checks, thin LTO, 16 codegen units, 7 for the model crate. The unit count and the two extra
functions (`vault_rows`, `grow_rows`) keep the B-tree step and the vector growth routine out of line, as they are in the node, where they
have many other callers. They are a build device and make no claim about the node's crates.

[body.bin](body.bin) is the unplaced compiler body. [records.json](records.json) binds the 16 relocation fields: allocator calls and
`handle_error` through RELATIVE GOT slots to FDE starts, `memcpy` and `_Unwind_Resume` by dynamic symbol, and direct calls to FDE starts
(0x513a740 B-tree step, 0x5963a10 vector growth, 0x5b211b0 drop of the collected rows).

Controls: flipping the low bit of any non-relocation byte is rejected (1,104). `filter().map()` instead of `filter_map` builds to
1,619 B. The same source with 16 units for the model crate builds to 1,707 B.

## Reproduce

```bash
p=research/work-items/RE-010-i3919-leader-open-vaults
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"            # committed body vs #115
python3 -B "$p/verify.py" --build    # two offline rebuilds + negative controls (needs cargo +1.95.0)
python3 tools/run_tests.py --only tests/test_exchange_leader_open_vaults_115.py
python3 -B tools/byte_window_overlaps.py
```

[offline.log](offline.log) has the output and tool versions.

## Results and limitations

One new window in the exchange component, 1,168 B, 1,117 raw-equal, 64 relocation bytes. The purpose of the list is not
visible in the callers, which drop it unused. No gate change.
