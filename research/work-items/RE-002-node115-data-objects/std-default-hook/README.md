# RE-002 #11363 · Default panic output selection

Foundation, rust-std. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 50a07c848f3b4a1272368381ae9bf32ff0fd70c0. Static only.

## Evidence

Change types: non-ui

Proof of change: The std-hook-links replay confirmed the incoming slot
0x64ec930 and only a masked match for the default hook. The new probe
places all 17 compiler relocations of its 355-byte FDE at ELF VA
[0x5c9b059,0x5c9b1bc). All bytes then agree, versus 27 differences
in the trial. The FS comparison uses -0x460. The call through 0x64ec940
at 0x5c9b0bf selects between two paths. LEAs at 0x5c9b0d2 and
0x5c9b121 pass distinct writer tables in RDX to the same closure at
0x5c8116c. The capture path calls the guard destructor at 0x5c740a0
and restores capture via the same slot at 0x5c9b140.

Runtime logs: records.json retains relocations, trial and placed bytes,
target comparisons, input hashes and FDE rows. linked.hex decodes to
the candidate bytes at the recorded offsets. Propose only these six
GOT words and six RELATIVE records (192 bytes). The counter slot
duplicates std-hook-links. Both 80-byte tables already have catalogue
entries and are excluded. Function names follow the compiled references.

| GOT VA | RELATIVE VA | Destination | Inferred role |
|---|---|---|---|
|0x64ec928|0x15b658|0x5c9af30|backtrace style, divergent callee|
|0x64ec938|0x15b688|0x5c9b290|payload as string|
|0x64ec940|0x15b6a0|0x5c9b500|swap capture|
|0x64ec630|0x15b370|0x5c98a80|Arc slow drop|
|0x64e06a8|0x137c70|0x5c843b0|contended lock|
|0x64e06b0|0x137c88|0x5c9f140|panic count zero slow path|

## Reproduce

From root with Python 3.12.3, GNU binutils 2.42, rustc 1.95.0
(59807616e), bundled rust-lld, libgcc_s and chrono-writer-relocations
glue.rs release dependencies under their existing licenses, run

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/std-default-hook
python3 "$p/replay.py" work/target/assets-fees-book-jem/release/deps >work/default115.json
cmp work/default115.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Test results: two independent ThinLTO builds agree (opt 3, 16 CGUs,
PIE, overflow checks). Link probes allow unresolved symbols and disable
relaxation. Named sections use observed addresses, PLT starts at
0x63f0a40, TLS padding is 0x430. For each slot rebase the trial GOT
from 0x64d0000 by the observed slot minus its linked location. Combine
only the corresponding four-byte linker fields. No target bytes enter
the probe. Each record is emitted by lld under conditional placement.
This does not recover one global link. All 24 data endpoint flips differ.

## Results and limitations

Of eight trial callees one matches raw, six only outside four-byte
PC32, PLT32, GOTPCREL, GOTTPOFF or TPOFF32 fields, and one fails.
At 0x5c9af89 the target LEA uses RDX (48 8d 95), the build RSI
(48 8d b5) before the getenv closure. Offset 91 is explicitly retained
as a mismatch. The style slot comparison establishes the placed record
only. Base make verify failed on tools/gas_auction_price.py (5a2e22f0,
RE-001-node115-record-insertion pins 79679c80). Base make catalogue-check
reported stale research/catalogue/components.json. No gate requested.
Next check the two writer tables' relocation records and method bodies.
