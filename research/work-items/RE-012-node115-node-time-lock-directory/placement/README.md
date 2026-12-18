# RE-012 #3927 | Which cleanup runs if the time-lock directory report unwinds?

Node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 8e5ebcde35. All addresses are ELF VAs with exclusive ends.
This follows the [directory probe](../README.md) and the
[18-field placement](../../RE-012-i3927-node-runtime-relocations-wave3/README.md).
Scope includes both Once callbacks reached from this build. The
[heartbeat probe](../../RE-008-i3926-heartbeat-setup-5a71ee0/README.md)
independently found those addresses in a different caller.

## Reproduce

From the repository root use fresh output directories. Linux x86-64,
rustc and Cargo 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. The existing MIT probe uses
ThinLTO, overflow checks, save-temps and the locked offline dependency
graph. Cargo.lock SHA-256
`6a374deeb295391c0edaeb01a2b2826744fa5068bb8796a36d45f9dbab762811`.
No execution of the captured programs or probe.

```sh
q=research/work-items/RE-012-node115-node-time-lock-directory
for d in work/dir30A work/dir30B; do
    CARGO_BUILD_JOBS=4 bash "$q/build.sh" "$d"
    python3 -B "$q/rebuild.py" --objects "$d" --check
done
python3 -B "$q/placement/verify.py" work/dir30A work/dir30B
(cd "$q/placement" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_node_runtime_node_time_lock_directory_115 tests.test_node_runtime_i3927_relocations_wave3_115
```

[verify.py](verify.py) requires identical exports from both builds.
[records.json](records.json) contains the object and native code, relocation
symbols and destinations, raw frames and decoded rules, exception bytes,
call coverage and referenced metadata. Use --write to regenerate.
[offline.log](offline.log) records the comparison and digest.

## Observations

Each interval has one overlapping FDE with these exact endpoints. Each
compiled body occupies a complete STT_FUNC and text section. The two
callbacks have identical object bytes. They are separate entries with
different placed displacements and are already registered as dependencies.

| Function | Raw | Outside RELA | Placed | CFI states |
| --- | ---: | ---: | ---: | ---: |
| Directory 0x5a69c10..0x5a69e57 | 504 | 491 | 583/583 | 16 |
| Once shim 0x5a353a0..0x5a35406 | 93 | 90 | 102/102 | 6 |
| Once closure 0x5a2c040..0x5a2c0a6 | 93 | 90 | 102/102 | 6 |

The two calls in 0x5a69e60..0x5a6a635 have displacement fields +0xfc
and +0x332. The following five fields complete the prior 567/583 placement.
Offsets refer to the first byte of the displacement. Use signed PC32,
GOTPCREL or PLT32 with addend -4, destination minus field VA minus four.
No other masks. Decode the directory separately to verify every destination.

| Directory offset | Destination | Witness |
| --- | --- | --- |
| +28 | 0x64e0918 | Caller +0x1b, points to 0x64f06c0 with initializer 0x17785f0 and initial word 3 at +80 |
| +54 | 0x93ad97 | Unique concatenation of the two object strings, immediately before publisher_visor_time_lock at 0x93ada6 |
| +425 | 0x64e0b18 | Caller +0x30f and +0x574, resolves to 0x150b310 |
| +496 | 0x64b8050 | Caller +0x6e2, null drop, size and alignment 8, methods at +24 and +32 |
| +503 | 0x64b8038 | Caller +0x6e9, std once.rs 219:20 with path at 0x44e31f |

Both callbacks use the same once.rs path at 219:49 through 0x64b80a0.
The two panic slots lead to 0x1680c10 and 0x5c9d1a0. The identical
15-byte name at 0x93adb0 is a suffix of the longer string. That choice,
0x435d7c and 0x43bed2 all fail placement. Adjacency is a layout inference,
validated here against the actual operand. Swapping the callback slots
also fails. The checker rejects one bit flipped at each of 787 code byte
positions, all 29 shifted destinations and both length boundaries per body.

## Exceptional control flow

The FDE points to 0x3e8fb8. Its 52 bytes agree with the object including
the action and type table. The seven ULEB call-site rows cover all eleven
calls when indexed by return PC minus one. Every call fits entirely within
its selected row. The checker rejects a bit flip at each LSDA byte.
Decoded CFI states agree at every byte in each function.

* An unwind during the directory test, recursive creation or error conversion
  goes to +0x225. The landing pad saves the exception and checks the string
  capacity. A nonzero capacity leads to the release through 0x64df4a0.
  Both paths resume via 0x63f0a50 and the _Unwind_Resume slot 0x64ee178.
* The report returns at +0x1ad, precisely the end of its interval. Its pad
  at +0x210 calls through the first word of the error table at +0x21b
  before joining the string cleanup at +0x228. If that indirect call
  unwinds, action 1 selects +0x21f and the panic-in-cleanup slot.
* The normal error drop at +0x1b5 has a different unwind destination,
  +0x225. The initial formatting and Once calls have no local pad.

This establishes the cleanup routes conditional on unwinding. Whether any
particular helper throws remains open. Report metadata at 0x64b8780 names
node/src/visor_time_lock.rs at 146:9 versus 24:9 in the probe. The code
placement leaves that data mismatch visible. The initializer, predicate and
report implementations are stand-ins. Callback agreement does not identify
the configuration type uniquely. The placement uses known target addresses
and supplies no independent full link or additional registered bytes.
No gate change. Next trace the concrete error table returned via 0x1500b90
to both indirect drops and test the caller's own cleanup intervals.
