# RE-001 #11362 · Oracle fields in the clearinghouse vector clone

Which maps are copied at row offsets +0x1f8 through +0x2b8, and can
their locations be distinguished when the code uses identical helpers?

Linux x86-64 node #115, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This extends [the vector replay](../RE-001-i11362-clearinghouse-clone/README.md)
at `9ce79e1913ed2c0feb551e00bd7d46c7a2782f30`. The source trees for
the typed ABCI codec, the exchange clone harness and the checkpoint
reader are unchanged between that revision and `bdf0209e0`.
The captured node was read only as data.

## Observation

0x5aecc13 passes row +0x148 to the named Oracle writer at 0x5180a30
via the call at 0x5aecc22. The earlier
[exchange probe](../RE-010-node115-exchange-state-clones/README.md)
puts Oracle at the correct offset in a 0x510-byte row. Its inner map
order differs. The two Rust Oracle layouts both occupy 0x1b0 bytes.

| Member | Old offset in row | Observed in row | Named writer call | Queue child | Tree child |
|---|---:|---:|---:|---:|---:|
| msoe.e | 0x218 | 0x1f8 | 0x5180bfa | 0x58383c0 | 0x5237bc0 |
| msoe.g | 0x238 | 0x218 | 0x5180c42 | — | — |
| lmpe | 0x1f8 | 0x238 | 0x5180c89 | 0x5846b10 | 0x522b810 |
| psro | 0x298 | 0x258 | 0x5180ca8 | 0x5850ca0 | 0x52165b0 |
| pmpo | 0x258 | 0x278 | 0x5180cce | 0x5835320 | 0x52194a0 |
| pmep | 0x278 | 0x298 | 0x5180cf4 | 0x5835320 | 0x52194a0 |
| mpcg | 0x2b8 | 0x2b8 | 0x5180d16 | 0x5852c50 | 0x522dd50 |

The trace checks each key and length in the writer or the helper
holding that key. It checks ten value arguments per row including
`pxs2`, `err_dur_guard`, `ror` and both parts of `msoe`.
For each map it checks the call site and destination inside
0x5b45e30..0x5b4864f and the address passed to the child. Queue calls
receive the field itself. Tree calls receive the root. The two price
maps share both children.

The synthetic rows have 0, 1, 64 and 65 entries in each of these six
maps. At 64 the contiguous copies occupy 3,584 bytes per EMA map,
1,024 per integer pair map and 3,072 for `mpcg`. At 65 every map has
the high-bit tag and height one. The corresponding root allocations
are 728, 288 and 640 bytes. These sizes describe just the roots.
There are 195 allocated blocks in the copy. The probe checks 22 distinct
oracle allocations individually, comprising four price buffers and
eighteen nonempty map buffers or roots.

## Clock behavior and controls

Each row contains two triples. The loop at 0x5b46410 advances by 96
bytes. Each price has two eight-byte quantities and three time words
in its first 28 bytes. The named writer at 0x517f270 omits `u` when
the three words at +0x10, +0x14 and +0x18 equal `(0xf6401a, 0, 0)`.
The reader gives an omitted clock those same words. The cases include
explicit and absent epochs, one and 999 milliseconds after the epoch,
and a 2024 timestamp. The complete output is 83,783 bytes after the
eight explicit epochs are omitted from the 83,959-byte input.
The strict Rust checkpoint API accepts the canonical form and
reports the explicit default at `Locus.cls` as noncanonical.

- The named writer runs with a guard against reads of original heap
  blocks during the clearinghouse vector write. Sharing a sibling's
  identical price array preserves every output byte. The distinct
  allocation check rejects the sharing.
- Exchanging the two 65-entry price map headers preserves all the
  tested shapes and owners. It changes the named output. Both Rust
  and the model reproduce the entire independently constructed
  swapped file and preserve the original data.
- Redirecting the third nanosecond load at 0x5b46441 to its neighbor
  in the instruction model fails the field comparison.

## Reproduce offline

Use Linux, Python 3.12 and the repository's Python dependencies.
The Rust checks use an installed 1.95.0 toolchain, a C toolchain and
the checked-in path dependencies. Disable networking. Run the first
two Python commands without any node input. For the last command
and the regression suite, mount the authenticated capture read-only
and noexec.

```sh
p=research/work-items/RE-001-i11362-clearinghouse-oracle
export CARGO_NET_OFFLINE=true RUSTUP_NO_UPDATE_CHECK=1
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
python3 -B "$p/layout_probe.py"
python3 -B "$p/trace_oracle.py" --native
python3 -B "$p/trace_oracle.py"
python3 -B -m unittest discover -s tests -p test_clearinghouse_oracle_clone_115.py -v
```

[Offline output](offline.log) contains the input and output digests.
`layout.rs` reuses the earlier Rust probe's field types and changes
only their declaration order in a separate type. The earlier packet
remains intact. The named Rust codec uses ordered maps and does not
claim the node's physical layout. The observed field use supports the
existing probable risk attribution. Exact compiler identity for the
10,271-byte parent, all unwind paths, other representations, and a
whole-node build remain open. No registry count or acceptance gate
changes here.
