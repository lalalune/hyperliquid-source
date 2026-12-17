# RE-009 #3910 · Six shard routers after Wave 4

Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The original assertion required the registry to point directly at
`rebuilt.hex`. The current entry points at `placed.bin`, with the
compiler object and its relocation list retained under `prior_candidate`.
[Regression results](checks.log) include both the router and storage
Wave 4 suites.

For each of the six 1,056-byte bodies, the test starts at the recorded
offset in the original four-body Rust build. It uses the parent packet's
checked destinations and each signed addend to reconstruct the 14
displacements published by Wave 4. Each reconstructed body must equal
the entire registered source slice, with the remaining 23 relocations
preserved in order. The two original files and both placement files must
still match their registry pins. The router test independently binds
every original destination to the ELF.

[Replay](operands.log) checks each unwind extent against the pinned
target. The original 5,562 raw byte matches become 5,856 of 6,336 after
placement. Each of 84 one-bit changes to placed operands fails the
comparison. All six shifted record pointers fail the binding check.
The remaining 138 fields are still masked. This validates the existing
placement without crediting another function or changing the registry.
No captured execution or compiler rebuild.

```sh
p=research/work-items/RE-009-node115-storage-shard-router-byte-matches/placed-bodies
python3 -B -m unittest -v tests/test_storage_shard_router_115.py tests/test_storage_i3910_relocations_wave4_115.py
python3 -B "$p/replay.py" | diff -u "$p/operands.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
