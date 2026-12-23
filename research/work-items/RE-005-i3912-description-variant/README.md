# RE-005 #3912 · Compact JSON description fields at 0x5131210

Action-wire, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 75912fff21 plus the companion xx packet. Why did the compact operation comparison leave
the description helper nine bytes too long? One relocation-qualified
serde_json dependency. No gate change.

## Evidence

Addresses are ELF VAs. The [operation probe](../RE-005-compact-operation-50c5a90/)
reproduces the complete 8315-byte caller at 0x50c5a90 outside fields.
Its table at 0x91a1c8 sends index 4 to changeOutcomeDescription and 6 to
changeQuestionDescription. The calls at 0x50c5ee2 and 0x50c6913 both
reach 0x5131210. Their control symbol is Compound::ordinary, a 506-byte
ordinary struct field writer whose error path calls Error::syntax.

The target's initial branch instead reaches 0x513131c on tag 1.
It loads the 40-byte unreachable diagnostic at 0x91c251, the location at
0x64a1f98, and calls the relative slot 0x64df730 bound to 0x1680e60.
That location is serde_json/src/ser.rs line 747 column 42. In the vendored
1.0.154 source this is the RawValue arm in SerializeStructVariant.
This supports the variant dispatch interpretation for valid Rust inputs.
On the map path the literal at 0x91b46c is description. Two calls go
to 0x50a3510 for escaping the key and value, and six reserve sites go
to 0x5963a10. No vtable operand observed.

## Reproduce

From the root on Linux x86-64 with rustc 1.95.0 (59807616e, LLVM
22.1.2), Cargo 1.95.0, Python 3.12.3 and pyelftools 0.33. Use fresh
work paths. No captured or probe executable runs.

```sh
p=research/work-items/RE-005-i3912-description-variant
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
for k in a b; do bash "$p/build.sh" "work/desc87$k" >"work/desc87$k.log" 2>&1; done
python3 -B "$p/census.py" work/desc87{a,b} >work/desc-replay87.log
diff -u "$p/offline.log" work/desc-replay87.log
python3 -B -m unittest tests.test_action_wire_compiler_windows_115 tests.test_action_wire_i3912_direct_serializers_115
```

Recording used --record then --register via upsert_windows in the
action-wire shard and make catalogue. [build.sh](build.sh) starts from
the locked RE-005 operation probe with the MIT serializer and its
compact Vec output specialization. It restores the two vendored struct
implementations with the same writer bound in the scratch copy. Both
builds use optimized release, ThinLTO, overflow checks, 13 dependency
units, seven control and four variant units.

## Comparison and limits

The restored probe produces a 7425-byte parent. Its table and name
operands still identify both arms and the same variant field symbol at
call offsets 990 and 3257. The 497-byte field is also produced with
seven units, where the reserve helper is 127 instead of 142 bytes.
Only the four-unit result is registered. No combined parent match.

Two clean builds reproduce the whole STT_FUNC and FDE
[0x5131210, 0x5131401), 455/497 raw and 449/449 outside 12 signed
four-byte PC32, PLT32 and GOTPCREL fields with addend −4. No wholly
raw-equal function. [census.json](census.json) records offsets,
destinations, hashes and controls. All nine call sites reach helpers
that qualify outside their own fields in the same build. The diagnostic
paths are compared by suffix and coordinates, including the source
pointer relocation addend. Absolute build directories differ.
[offline.log](offline.log) records 12 matching relative CFI rows, no
LSDA, rejection of both extent changes and all 497 one-byte mutations.
Nested helper operands, diagnostic placement, full linking and compiler
settings remain open. Next isolate the numeric-field inlining needed
to restore the 8315-byte parent without losing this variant dispatch.
