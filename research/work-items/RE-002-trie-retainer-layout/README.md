# RE-002 #11387 #3929 · Which Alloy builds reproduce both retainer cleanups?

Foundation / vendored-crates. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2911f2cf6a. Static ELF analysis and compilation only.

## Result

The default alloy-trie 0.9.5 build with alloy-primitives 1.6.1 qualifies
both existing HSE2 retainer windows. **Alloy-primitives 1.5.2 with rand
also qualifies** with the same object bodies throughout both call trees.
Without rand the 1.5.2 build reproduces the original negative body hash
even though the earlier census used alloy-trie 0.9.4. Its eight differing
fixed bytes are +68, 84, 85, 100, 250, 280, 350 and 378 in both copies.

All coordinates below are ELF VAs, ends exclusive. The two physical FDEs
share one 513-byte compiler body stored once in bodies.bin. They have
distinct caller and cleanup destinations. Each has 477/513 raw and
477/477 fixed bytes equal. Only the nine four-byte object relocation
fields per copy are excluded. No placed bytes, added windows, additional
helper credit or gate changes.

| Retainer | HashBuilder call sites | AddedRemovedKeys | Tracking | Caller Arc slow path |
|---|---|---|---|---|
| [0x143aa90,0x143ac91) | 0x143a9db, 0x143aa27 | 0x143a7e0 | 0x143aa60 | 0x1437150 |
| [0x144bf30,0x144c131) | 0x144be7b, 0x144bec7 | 0x144bc80 | 0x144bf00 | 0x144d6b0 |

Both 501-byte parents at 0x143a860 and 0x144bd00 qualify, including
their two E8 fields pointing at the corresponding retainer. The compiler
emits PLT32 fields at +489 and +501 for the two local cleanups (126 and
48 bytes), +509 for _Unwind_Resume at 0x63f0a50, and six GOTPCREL fields
for _rjem_sdallocx via 0x64df4a0 (RELATIVE addend 0x635de30). The local
cleanups and 61-byte Arc slow paths qualify too. These checks use existing
caller and helper addresses solely to discriminate the vendored candidates.

## Discriminating controls

[Offline output](offline.log) lists both independent builds per mode with
lock digests, static size constants, and for each FDE the address, emitted
and target lengths, raw and fixed equal counts and fixed differences.
The size probe returns B256Set, ProofRetainer and HashBuilder sizes in
bytes through stores to the result pointer. It is never executed.

| Build change from default | Sizes | Retainer | Parent |
|---|---|---|---|
| None | 40, 280, 520 | qualifies | qualifies |
| std without default features | 40, 288, 536 | qualifies | +141,157,177 differ |
| std plus map-hashbrown without defaults | 40, 280, 520 | 432 B | 513 B |
| alloy-trie 0.9.4 | 40, 280, 520 | qualifies | 485 B |
| alloy-primitives 1.5.2 | 32, 264, 504 | eight differences | three differences |
| preceding row plus rand, unchanged lock | 40, 280, 520 | qualifies | qualifies |

In the public sources, proof/added_removed_keys.rs holds two B256Set
fields. In alloy-primitives src/map/fixed.rs the fixed-byte map builder
uses foldhash RandomState in 1.6.1. In 1.5.2 it uses the Fx builder,
selected in src/map/hasher.rs according to std and rand. The two 8-byte
size changes explain the 16-byte shift from +0xe8 to +0xf8 in the load
at retainer +65. The version comparisons also change transitive dependencies.
Only the 1.5.2 feature pair isolates rand and its enabled edges.

## Reproduce

From the repository root on Linux x86-64 with the locked crates cached,
rustc 1.95.0 (59807616e), Cargo 1.95.0 (f2d3ce0bd), Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. Use fresh work/retainer-115/{a,b}.
The probe takes pointers to the public types' drop glue. A library
consumer of BranchNodeCompact makes the Arc slow path available upstream.
Release ThinLTO, overflow checks, default codegen units, bytes 1.11.1,
nybbles 0.4.8 and tikv-jemallocator 0.6.0 are held fixed.

```sh
p=research/work-items/RE-002-trie-retainer-layout
bash "$p/build.sh" a
bash "$p/build.sh" b
python3 "$p/replay.py" >work/retainer-115/replay
diff -u "$p/offline.log" work/retainer-115/replay
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

Regeneration uses replay.py --write then register.py --apply and make
catalogue. The shard-aware replacement keeps both original inline IDs and
prior candidates. [Records](records.json) contain object symbols, field
bindings, target and source hashes, FDEs, CFI and LSDA bytes. The reused
reader.inspect checks complete STT_FUNC sections against actual FDEs,
CFI apart from trailing zero padding and LSDA bytes where present.
It rejects a one-byte boundary shift, first-bit corruption and omission
of the first field on each qualified body.

The retainer's indirect call at +207 through [rcx+0x20] is unresolved.
CIEs, runtime vtable values, allocator and unwind implementations,
the parent panic path, final link, unique upstream versions and full graph
remain open. Next discriminate the two surviving builds at code that
uses the fixed-byte set hasher, since its cleanup only sees the layout.
