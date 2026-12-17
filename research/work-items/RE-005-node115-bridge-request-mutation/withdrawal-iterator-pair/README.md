# RE-005 #3917 bridge withdrawal iterator pair

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base f65324ee6240074e951a494742f0c0f3953407a2. From repository root

~~~sh
d=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-iterator-pair
python3 "$d/replay.py" > /tmp/pair.log && cmp /tmp/pair.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: sibling withdrawal-into-kv recorded 257 vs 316 and 221 vs 276 bytes at inline threshold zero. Using its identical policy.rs and probe.rs with default optimization thresholds and two codegen units separates next_leaf_edge and into_kv from both next calls. Both complete extents now agree.
- Test results: two clean rustc 1.95.0 builds agree. 544/592 raw bytes equal, 592/592 after placement. Rejected each of 544 non-relocation byte changes and 12 wrong destinations. No masks or trimming.
- Runtime logs: offline.log records FDEs, compiler and target bytes, ELF data and controls. Static only with binutils 2.42. No captured execution.

## Mapping

The calls at 0x368a1ef and 0x3689b48 in withdrawal-no-voter land at
0x37c6450 and 0x37c9b00. That packet retains the instruction listings.
Exhaustion returns zero. Positive length decrements before checking the
front state. Missing state and exhausted ascent reach distinct unwraps.
Both refer to navigate.rs at 0x43a956 via RELATIVE relocations.
Compiler records match line 161 column 36 at 0x646aa60 and line 534
column 47 at 0x646ebd8. An initial uniqueness check failed. Identical
copies exist and the two target caller references select the listed VAs.
The unwrap_failed GOT slot resolves to registered rust-core 0x1680c10.

Both next_leaf_edge output sections match the already registered FDEs
at 0x35c1c20 and 0x35c1cf0 raw. An initial per-symbol section lookup
failed for narrow because both into_kv symbols alias a single 19-byte
section. Its raw bytes match withdrawal-into-kv, which resolves the
diagnostic at 0x34affe0. All six object relocations per caller use
destination minus four minus field VA in memory. No linked ELF claim.

## Controller candidates

records.json identifies compiler.hex decoded offsets 0 and 316 with
sizes 316 and 276, raw counts 292 and 252. Register only these two
rust-alloc dependency windows. Layout witnesses do not prove original
types. Unwind tables, integration and full gates remain open. Next
check the flat nonempty path in the two withdrawal wrappers.
