# RE-008 / #3926 · Which server values are released by the two 158-byte cleanups?

Consensus, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `a71d65120ea4504619f08a85cb69d02d0021dc52`. Static only.
One Rust destructor specialization accounts for two disjoint ELF copies.
Neither is raw equal. Both are relocation-qualified. No gate request.

## Reproduce

From the repository root on x86_64-unknown-linux-gnu with rustc 1.95.0
(59807616e, LLVM 22.1.2), Cargo 1.95.0, Python 3.10+ and pyelftools 0.33.
[probe.rs](probe.rs) uses the MIT
[Links layout and locked harness](../RE-008-node115-consensus-links-drop-bytes/)
and its Tokio 1.53.1 and tikv-jemallocator 0.6.0 dependencies. The script
builds dependencies offline and emits ThinLTO objects twice into separate
temporary directories. It compares the symbol, bytes, relocation records,
CFI and exception table on both builds. No target or probe runs.

```sh
d=research/work-items/RE-008-node115-server-links
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/census.py" >work/links-replay.log
cmp "$d/offline.log" work/links-replay.log
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

To regenerate the comparison use `python3 -B "$d/census.py" --write`
and capture stdout as offline.log. [register.py](register.py) applies
the repository census registrar to a scratch registry for overlap checks,
then to the consensus shard. Run `python3 -B "$d/register.py"` and
`make catalogue` to regenerate the registration. The two entries use the
same complete 158-byte STT_FUNC at offset zero in [bodies.bin](bodies.bin).

## Evidence

All coordinates are ELF VAs. The [comparison](census.json) contains
FDE bounds, both body hashes, every raw difference and all RELAs.
The [log](offline.log) includes call and argument bytes, unwind bytes
and decoded endpoints. The two callers each reference a relocated
Location for node/src/consensus/server.rs line 217 column 45. The
LEAs at 0x2af22b9 and 0x2cbd98c resolve to 0x64482c8 and 0x644e4d0,
both pointing to the 28 bytes at 0x432bae.

| Complete FDE, end exclusive | Server caller FDE | Selected E8 sites | Raw equal | Outside relocations |
|---|---|---|---|---|
| 0x2a93f30..0x2a93fce | 0x2af0660..0x2af45e1 | 0x2af403c, 0x2af4353 | 116/158 | 114/114 |
| 0x2c82ab0..0x2c82b4e | 0x2cbbbe0..0x2cbfc3f | 0x2cbf6b7, 0x2cbf9d6 | 115/158 | 114/114 |

The first call in each row passes rsp+0x530 or rsp+0x540 respectively.
Both second calls pass rbx+0xc20. On entry rdi supplies the value address.
The initial call precedes two atomic decrements via pointers at offsets
0 and 8. Each zero count takes its own slow path. The tail transfer
passes the value at +0x28. Cleanup paths repeat outstanding releases.
These are the only masked fields, all four bytes with addend -4.

| Offsets in each copy | Object RELA | Target and inferred role |
|---|---|---|
| +8 | PLT32 | 0x2cdb850 Tokio Tx drop, decrement at +0x1c8 and block bit set at +0x410 |
| +0x1a, +0x60 | GOTPCREL | 0x64e71f0 → 0x5a8bb00 numbered sender Arc slow release |
| +0x2e, +0x74 | GOTPCREL | 0x64e4ca8 → 0x5a8c0f0 counter Arc slow release |
| +0x41, +0x80 | PLT32 | 0x2a93300 or 0x2c82250 plain counted sender, jump then cleanup call |
| +0x88 | PLT32 | 0x63f0a50 PLT stub with _Unwind_Resume JUMP_SLOT |
| +0x8e, +0x94, +0x9a | GOTPCREL | 0x64df4c0 → 0x1680cab panic during cleanup |

The verifier checks direct destinations, GOT RELATIVE addends, opcodes,
symbol families and paired releases. The numbered and plain sender
interpretation follows [batch 17](../RE-008-node115-consensus-identity-batch-17/)
and the upstream Links layout. Names and the contents between +0x10 and
+0x28 remain inferred. No vtable dispatch is visible in these FDEs.
Both 48-byte exception tables match at 0x2561e8 and 0x270bd8.
CFI agrees except four extra trailing DW_CFA_nop bytes in the object.
The CIE agrees apart from its personality pointer.

## Controls and remaining gaps

* The same non-relocation bytes occur at 0x2a95480. Its first call goes
  to 0x2cdb600 and the endpoint test rejects it. No registration for it.
* Each copy rejects truncation and extension by one byte and a low-bit
  change at each of 158 positions, including masked displacements.
* With the LLVM import limit raised from 10 to 15 the object measures
  194 bytes. The successful setting is a build hypothesis.
* Direct Tx and plain sender helper sizes in this build are 45 and 137
  versus 581 and 270 in the target. Prior registrations of the plain
  senders and Arc slow paths receive no new credit. Helper bodies, the
  unwind runtime, personality, final placement and component denominator
  remain open. Can a separate Tokio instantiation reproduce 0x2cdb850
  including its wake and close paths?
