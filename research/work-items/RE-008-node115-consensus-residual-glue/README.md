# RE-008 · Five small residual helpers near consensus code (#3926)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses.

The [FDE residual ledger](../RE-001-node115-fde-residual-ledger/residual.tsv) attributes
these five unregistered FDEs to consensus by neighbourhood only. This packet compares them
and registers them as **foundation / rust-alloc** compiler glue, not consensus code.

## Evidence

Change types: non-ui

Test results: [offline.log](offline.log) holds the node digest, the rustc version, the full
[verify.py](verify.py) output and the target disassembly behind every number below.

Proof of change: [probe.rs](probe.rs) (object-only, never linked or run),
[records.json](records.json) and [bodies.bin](bodies.bin) (unlinked function sections, in record order).

Runtime logs: none. Only rustc ran. The captured ELF is read, never executed. No networking.

## Observations (from offline.log)

| Target FDE | Bytes | Raw equal | Non-relocation equal | Direct callers | GOT slot -> destination |
| --- | ---: | ---: | ---: | --- | --- |
| 0x5967cb0 | 29 | 26 | 25/25 | 0x5b430d2, 0x5b451b1 | 0x64df4a0 -> 0x635de30 `_rjem_sdallocx` |
| 0x5967cd0 | 25 | 22 | 21/21 | 0x5b431c1 | 0x64df4a0 -> 0x635de30 `_rjem_sdallocx` |
| 0x5967cf0 | 28 | 25 | 24/24 | 0x5b4cd7c | 0x64df4a0 -> 0x635de30 `_rjem_sdallocx` |
| 0x5967d10 | 28 | 25 | 24/24 | 0x5b4ebbc | 0x64df4a0 -> 0x635de30 `_rjem_sdallocx` |
| 0x57d1590 | 20 | 17 | 16/16 | 0x566e632, 0x566e72b | 0x64df700 -> 0x1689750 `<str as Debug>::fmt` |

That is 130 bytes in five windows. Each source section has one GOTPCREL field. Applying
S + A - P with the observed GOT slot reproduces every target byte. Flipping any byte
outside the relocation field fails the comparison. Two compiler runs give identical objects.
Both GOT destinations are already registered under the symbol names the object relocations use.

## Inferences

- 0x5967cb0, 0x5967cd0, 0x5967cf0 and 0x5967d10 release a Vec buffer laid out `{cap, ptr, ..}`
  with element sizes 288, 512, 352 and 328 bytes and alignment at most 16, through
  `sdallocx(ptr, cap * size, 0)`. The 288-byte stride also appears in the caller element loop
  (`lea rbx,[r12+0x120]` at 0x5b430b5). The probe uses `[u64; N]` elements. That fixes only
  size and alignment; the real element types are unknown.
- 0x57d1590 is `<&String as Debug>::fmt`, or another `&T` forwarder whose `T` keeps `ptr, len` at +8, +16.
- The residual ledger labels the callers 0x5b41380, 0x5b44140, 0x5b4cbe0 and 0x5b4ea10
  `dependency:rust-alloc`, and 0x566e010 is a registered revm window. Neither placement supports consensus ownership.

## Unknowns

The original element types are unknown, and so is whether rustc emitted these as
`drop_in_place::<RawVec<T>>` or as another shim. The neighbouring 5-byte thunk 0x5967d80,
the enum Display table function at 0x57d15b0 and the format helper at 0x5966e00 stay unregistered.

## Credit

Four newly registered, relocation-qualified windows (110 B), attributed to foundation/rust-alloc.
0x57d1590 was **already registered** by 56576ff20 (RE-001-node115-upper-twins-2, masked twin of
0x16a22a0) before this packet landed. This packet first registered it a second time, which made the
registry overlap; the duplicate registration is removed. Its comparison is kept as corroboration only.
No consensus byte credit. No gate change.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-residual-glue
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```
