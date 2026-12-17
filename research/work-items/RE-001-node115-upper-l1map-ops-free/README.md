# RE-001 node 115: upper-half L1Map generics equal to the alt-l1map-ops probes

Issue 3929 (upper half of node 115 .text). Node 115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** 3 functions of the unchanged probe programs of
[RE-001-node115-alt-l1map-ops](../RE-001-node115-alt-l1map-ops/README.md) equal 31 complete upper-half .eh_frame FDEs
(6,206 bytes) that had no registered window. Every byte outside the 172 relocation fields and every exception table is
equal, and the comparison resolves every operand (`rebuild.py` reuses that packet comparison: calls reach FDE starts or
the import the source names, one source symbol goes to one place in a body, constants compare by content or panic
location). All 31 are newly registered here in `research/byte-windows/foundation-upper-l1map-ops.json`.

| Family | Windows | Bytes | Dependency |
| --- | ---: | ---: | --- |
| `drop_in_place` of L1Map row layouts | 28 | 5,642 | rust-core |
| `Drop` for `vec::IntoIter` of rows | 3 | 564 | rust-alloc |

The 31 starts are listed in `records.json` and in the shard.

## Why these were free

The same search also equalled 17 upper-half `Vec` `from_iter` FDEs (10,919 bytes); they were registered by
RE-001-node115-alt-l1map-library while this packet was being pushed, so they are not recorded here (already registered).

Most of these starts were registered earlier by the RE-001-node115-upper-twins rounds as masked twins of lower-half
siblings and were retired under rule (h), because their relocation sites reach other callees than the sibling. Here
the source is a real compiled function, and each window has its own operands resolved and recorded in `records.json`;
nothing is copied from a sibling. The alt-l1map-ops search did not see them because the twin windows still covered them.

## Method

`rebuild.py` imports `RE-001-node115-alt-l1map-ops/rebuild.py` (and through it the rows packet) and changes only two
things: records are written to this directory, and the free-FDE search keeps starts at or above the .text midpoint that
the alt-l1map-ops packet does not already record. `register.py` writes the shard and pins the digests of
`records.json` and `bodies.bin`. `offline.log` holds the commands and their output.

## Unknowns

- Types are layout stand-ins (as in the alt-l1map-ops packet). A match fixes the layout of what is destroyed or
  collected, not its type, its name or the component that owns the map.
- 30 of the 141 code destinations that callees.py inspects reach FDE starts that no registered window covers (listed by
  `callees.py` in `offline.log`). For those the callee is checked only as an FDE start that the same source symbol
  reaches consistently within one body; its body is not compared.
- `0x53d9b80` and `0x53da3d0` are attributed to abci by RE-009-i3923-abci-l1map-drops-wave7, whose probe reaches
  183 of 202 bytes and registers nothing there. This packet keeps the alt-l1map-ops attribution (foundation, rust-core
  dependency) because it equals the generic body, not the caller.
- Upstream sysroot code: every window carries a `dependency` tag and is not first-party credit.

This packet closes no gate.

## Reproduction

    python3 -B research/work-items/RE-001-node115-upper-l1map-ops-free/rebuild.py --build /tmp/l1map-ops --write --discover
    python3 -B research/work-items/RE-001-node115-upper-l1map-ops-free/rebuild.py
    python3 -B research/work-items/RE-001-node115-upper-l1map-ops-free/register.py
    python3 -B -m unittest tests.test_upper_l1map_ops_free_115

The first command compiles the probes with Rust 1.95.0 and repeats the search. Nothing is executed.
