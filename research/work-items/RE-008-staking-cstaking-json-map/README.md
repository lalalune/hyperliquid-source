# RE-008 #3928 · CStaking JSON map construction and cleanup

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Staking. Reference 4ddc99e94e. All target addresses are ELF VAs.
The [original dispatch comparison](../RE-001-node115-staking-map-closure/)
found a 25,938-byte candidate with 8 of 22 matching dispatch helpers.
Can a compiled visitor also account for the output fields and the
separate validator and signer cleanups?

## Evidence

The E8 at 0x1e91f0b in 0x1e91e20 enters [0x1d793e0, 0x1d7f619).
The header entry leads to FDE 0x10aeeec, LSDA 0x1c742c. The LEA at
0x1d794e0 selects the 27-entry table at 0x5cf260. The comparison
replays the prior dispatch decoder on both complete instruction streams.
All 26 named arms agree in order, as do the 17 missing-field keys.
The other arm reaches ignore_value at 0x1d7a0da.

The visitor saves RDI at stack offset 0x50 and reloads that pointer
into R12 before the copy at 0x1d7e3b8. Its 136-byte size agrees with
the first field in the Rust probe. Slot 0x64df508 has a GLOB_DAT
relocation for memcpy. From 0x1d7e3be through 0x1d7e749 there are 59
stores through R12. All 59 store instructions agree byte for byte
in field order with the compiled visitor. Stack loads differ. Together
with the copy they write each byte of [0, 0x35d) once. None crosses a
field boundary given the offset_of! array emitted in the same build.
The Rust type occupies 0x360 bytes. The last three bytes are unwritten
on this path. The inferred names below use this layout and dispatch
order. Matching stores alone cannot prove the values in the registers.

| Field | Result offset | Observation |
|---|---:|---|
| stakes | 0 | 0x88-byte copy from RSP+0x640 |
| proposals | 0x130 | Two 16-byte stores. Cleanup calls 0x1d96a70 and 0x24fe800 |
| jailed_signers | 0x150 | 88 bytes, separate cleanup through 0x1d9de50 |
| jail_until | 0x1a8 | 0x1d7ab7f calls 0x2d87af0, stores into RSP+0x300 |
| signer_to_last_manual_unjail_time | 0x1c8 | 0x1d7a1b6 calls the same reader, stores into RSP+0x2c0 |
| pending_withdrawals | 0x248 | 64 bytes, reader 0x1ea05e0, cleanup 0x1db4530 |
| gms | 0x340 | 86400.0 from 0x459ac0 through RSP+0x348 to 0x1d7e70f |
| vms | 0x348 | 864000.0 from 0x4599f8 through RSP+0x340 to 0x1d7e722 |
| lsc | 0x350 | Four-byte store then eight-byte store |
| allow_all_validators | 0x35c | Final byte before jump to epilogue |

The gms and vms default paths start with bit tests at 0x1d7e35e
and 0x1d7e38b. The Rust temporary offsets for these two constants
are reversed. The destination offsets and constants agree.

## Implementation and comparison

Two locked builds of the MIT [state model](../RE-008-alt-state-type-decoders/)
use the EpochState time default and Hash32 proposal key from earlier
comparisons. The probe retains set iteration and two drop functions.
It emits the CStaking layout as static data. The library uses four code
generation units and the final crate uses ThinLTO import limit 95.
These are reproduction settings. No original build flags are inferred.

Both builds produce the same 25,717-byte STT_FUNC. Register one
**extent mismatch** against 25,145 target bytes. No common mask, padding,
aligned credit, helper registration or gate change. The target has
221 calls, the object 226. census.json records each instruction offset,
raw call bytes and covering LSDA range index where present. The two
call-site tables have 90 and 97 ranges and the CFI programs differ.
The full five-call excess under the proposed pairing comprises two
allocator calls through 0x64df4a0, one signer tracker drop at object
+0x18c9 and two signer clock tree drops at +0x1a5e and +0x1b06.
Neither target clock read has such a drop on its immediate success
path. Both jump to 0x1d79531.

39 of 52 distinct direct object-backed helpers agree outside their own
four-byte relocations, including 11 of the 22 dispatch destinations.
The other direct destination is the unwind PLT entry. The pairing uses
dispatch indices, compiled names, and unique helper matches within
the direct callees. For the two 39-byte and two 43-byte map drops,
the nested tree body distinguishes otherwise ambiguous matches.
The seven map readers, optional reserve, signer tracker reader and
drop, time, Wei and peek_error remain unequal. The paired calls do
not establish general data, vtable or personality linkage.

* The 133-byte drop at 0x1d95f80 agrees outside fields. Its tree and
  deque helpers at 0x247c020 and 0x24fed70 also agree. Both calls to
  0x1db3b50 lead to a 216-byte body with non-field differences.
* The 327-byte drop at 0x1d9de50 measures 247 bytes in the main build.
  Retaining iteration over Round to BTreeSet of CSigner produces a
  25,512-byte visitor with four calls to a matching 327-byte drop.
  All four nested bodies at 0x24ffd40, 0x2483b90, 0x2447f90 and
  0x246e3a0 agree outside their fields in that control build.

These results support distinct tracker layouts. No one build closes
both paths. Next isolate the two extra signer clock tree drops and
the divergent validator state cleanup at 0x1db3b50.

## Reproduce

From repository root on Linux x86-64, Rust 1.95.0, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. Use fresh names. The dummy linker
leaves compile-only objects. No target or candidate execution.

~~~sh
p=research/work-items/RE-008-staking-cstaking-json-map
bash "$p/build.sh" r29d
bash "$p/build.sh" r29e
bash "$p/build.sh" r29j rounds
python3 -B "$p/verify.py" work/json5/r29{d,e,j} >work/map29.log
cmp "$p/offline.log" work/map29.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x1d793e0 --stop-address=0x1d7f619 artifacts/node/115/hl-node
~~~

Use --write to regenerate bodies.bin and census.json. Only the full
visitor goes in bodies.bin. The census includes both compiled epoch
drops. The verifier rejects a shortened dispatch table, swapped keys,
a changed final store, a truncated LSDA and helper byte mutations.
Offsets within each stream are relative to its start. To register run
`python3 -B "$p/register.py"` and `make catalogue`.
