# RE-005 #3929 Batch size, encoder and native I/O cleanup

Serialization, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `ce7e8f477cc6e68e6bcca36b8ce8c0fb1a044391`.
Partial identity result. The only new registration is the serialization
codec inventory entry 0x5861e30. No gate change.

## Question and overlap

Can the typed encoder and real error destruction coexist with the measured
wrapper? RE-005-i3929-serialization-rebuild-batch-cost matched this wrapper
using integer carriers, a callback, and release hooks. Its native-error
control produced 292 bytes. RE-005-node115-serialization-size-record-encoders
separately matched the batch encoder with placeholder error variants that
would give different destruction. This probe compiles all three FDEs together,
checks the wrapper's actual Rust callee symbols and validates the exception
metadata, including the indirect drop inside std::io::Error cleanup.

`batch.rs` and `model.rs` adapt the MIT size-record-encoders harness and
the error type from RE-005-node115-serialization-addr20-u64-decode. The
borrowed slice replaces raw parts. Vec encoding is specialized to bytes.
The header stays an explicit unresolved Rust ABI call. This object is
never linked or executed.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, rustc and Cargo 1.95.0.
Use hydrated inputs and the locked allocator dependencies available offline.
From repository root run

```sh
p=research/work-items/RE-005-node115-serialization-batch-cleanup
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/rebuild.py" --controls
python3 -B -m unittest -v tests.test_serialization_batch_cleanup_115
objdump -d -Mintel --start-address=0x5861e30 --stop-address=0x5861ec5 artifacts/node/115/hl-node
objdump -s --start-address=0x935e20 --stop-address=0x935e40 artifacts/node/115/hl-node
```

The script gives exact compiler invocations. It builds the size model as
a one-CGU rlib, then the consumer with ThinLTO, PIE, 16 CGUs, opt-level 3,
checked overflow and v0 symbols. It reuses the shared-blob packet's locked
tikv-jemallocator build. Use `--write --controls` to regenerate the raw
comparison and `--register` followed by `make catalogue` to update the
shard through the repository registry tool.

## Evidence

All coordinates are ELF VAs. The ranges below use actual FDEs, end exclusive.
The target caller at 0x4faf1bb in 0x4faef80 calls the first row.

| FDE | Raw equal | Equal outside RELAs | Fields | Equal-length candidates passing the mask |
| --- | ---: | ---: | ---: | ---: |
| 0x5861e30..0x5861ec5 | 135/149 | 133/133 | 4 | 1 |
| 0x5b569b0..0x5b56aba | 248/266 | 246/246 | 5 | 1 |
| 0x57e1970..0x57e1a3e | 191/206 | 186/186 | 5 | 77 |

The three unlinked symbols are concatenated in `bodies.bin`.
`records.json` retains raw differences, hashes, mask fields, resolved
destinations, table RELAs and candidate lists. Only actual four-byte PC32,
PLT32 and GOTPCREL operands are excluded. No placement. The 77 similar
cleanup bodies are disambiguated here by the direct call at 0x5861eb7.
No helper or twin credit is added. All three CFA programs agree under the
unwind-wave2 alignment rules. The I/O cleanup's 14-byte LSDA agrees, and
its CIE agrees outside the validated personality displacement.

The wrapper supplies a reference to the batch reference and a counter
pointer at encoder +16. Tag 8 returns the current count. At 0x5861e7b the
eight signed displacements at 0x935e20 select branches. Each compiler
table relocation has the cost section as its base. Subtracting the
entry's position from its addend recovers the branch offset. Tags
0, 1, 2, 4 and 6 return at 0x5861e8b. Tag 3 tests capacity and frees
only when nonzero. Tag 7 releases 16 bytes. Tag 5 passes the I/O payload
to 0x57e1970. None of these paths rolls back the count. Implicit destruction
in this harness gives 279 bytes. The explicit match and separate I/O
module give 149. See `offline.log` for both builds, one-bit changes at
all 621 code and 32 table offsets, and six unwind controls.

## Limits

These names and the choice of explicit match are inferences. The measured
instructions establish valid-tag dispatch only. Header behavior, the
varint callees, allocator internals, the possible dynamic error vtables and
their destructors remain outside this comparison. The checked overflow
Location points at z_forks/bincode-fork/src/enc/write.rs line 78 column 9.
The model carries its own source coordinates, so no Location data equality
is claimed. The next comparison should replace the header boundary with
the encoder at 0x5829040 and check both varint calls to 0x5822850 in the
same compilation.
