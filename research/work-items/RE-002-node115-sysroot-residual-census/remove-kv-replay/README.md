# RE-002 #3929 residual census at 0x26dfbe0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The failing check on `ba481743914ddaf3aec00bbb78c0a1d178cc4887`
applied the wave 3 residuals to a replacement body. The registry kept
`node115-i3929-hse3-26dfbe0` and moved its source to `prior_candidate`.
The original owner replay and its nine negative comparisons remain intact.

The target FDE spans [0x26dfbe0, 0x26dfcd0). For each row, read 240 bytes
from that packet's `bodies.bin` and use its own `census.json` record.

| Packet | Record | Offset | Equal raw bytes | Equal outside relocations |
| --- | ---: | ---: | ---: | ---: |
| RE-002-i3929-harness-same-extent-wave3 | 123 | 32354 | 176/240 | 176/192 |
| RE-002-node115-harness-rematch-04 | 5 | 517 | 192/240 | 192/192 |

The only differences between the compiler bodies are the 16 historical
literal offsets, in eight instructions. For example, both copy sizes
change from 0x88 to the target's 0x130. Each candidate has the same twelve
four-byte RELA fields with addend -4. The test checks the replacement link,
hashes, masks, raw comparisons and each set of literal differences.

Two references marked open in batch 04 have an independent static check.
The calls with displacement offsets 59 and 151 use `ff 15`. Adding the signed
displacement to the next instruction VA gives 0x64df508 in each case.
The target's `.rela.dyn` record at this GOT slot names symbol 7, the
`memcpy@GLIBC_2.14` import. Both compiler objects use GOTPCREL relocations
for `memcpy` there. This identifies the import only. The loader's eventual
pointer, other callee identities and a complete placement remain open.

## Replay

Run from the repository root with the Python test dependencies available.

```sh
PYTHONPATH=$PWD:$PWD/tools:$PWD/tests python3 -B -m unittest -v \
  test_sysroot_residual_census_115 test_sysroot_import_placements_115 \
  test_harness_rematch_115 test_audit_i3929_harness_same_extent_wave3_115
objdump -M intel -d --start-address=0x26dfbe0 --stop-address=0x26dfcd0 artifacts/node/115/hl-node
readelf -rW artifacts/node/115/hl-node | grep '^00000000064df508 '
```

The compiler checks used the two existing harnesses and their locked
dependencies. The build commands in `offline.log` run with `prior` and
`current` as the respective first arguments in a scratch script outside
the source tree. Cargo's cache must contain the pinned inputs. The final
linker is suppressed. Inspect 240-byte `remove_kv` STT_FUNC entries in
the resulting x86-64 ET_REL objects, compare the complete slices with
the two sealed sources and compare each section-relative RELA field by
offset inside the function, kind, width and addend. The two current
symbols have the same bytes but different suffixes from the recorded
symbol. These matches establish neither a unique generic instantiation
nor target source identity.

The log records the initial failure, byte offsets, compiler comparisons,
in-memory corruption checks and focused suite. Local paths are omitted.
The capture was read as data only. No registry or credit change.
