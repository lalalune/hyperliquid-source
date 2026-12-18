# RE-009 #3923 · Cached and rebuilt LtHash tables

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `66cb3673db867db9dec9b31bbcb224fbaf2380bd`.
Static only. Can the cached and cold paths, including cleanup after a
failed rebuild, be explained by one Rust implementation?

## Evidence

All addresses are ELF VAs. The index and decoded .text FDEs give
exclusive ends. The incoming calls are in 0x38c2690. Table names follow
the [prefix and batch evidence](../RE-009-node115-checkpoint-hash-batches/README.md).
The [ABCI inventory](../RE-009-node115-abci-mapped-inventory/inventory.tsv)
lists the third function as a bracketed residual. The Ec scan, separate
descriptor cleanup, and call from the same loader identify its role.

| Table | Caller site | Constructor FDE | Scan | Context cleanup |
| --- | --- | --- | --- | --- |
| Accounts | 0x38c2867 | 0x3c27f30..0x3c28210 | 0x3d4acf0 | 0x3cf05f0 |
| Storage | 0x38c28c8 | 0x3c28210..0x3c284f0 | 0x3d4a640 | 0x3cf2520 |
| Contracts | 0x38c2899 | 0x3c284f0..0x3c287d0 | 0x3d4b410 | 0x3cf0290 |

The complete decodes have 32 PC-relative external fields each. Only
the scan at +0xb0 and cleanup at +0x2ce have different destinations.
The diagnostic diff in [records.json](records.json) uses field ordinals
and zero-based instruction indices for local jumps. It keeps raw source
bytes, relocation types and addends, all three target hashes, resolved
fields, FDEs and exception tables. No byte mask or aligned score is used.

* At +0x2c the tag comparison selects the cached record for 1.
  After checking the shared Once word, that path copies 248 bytes of
  context and 2064 bytes starting at record +8, bypassing the scan.
* Both branches read 0x64f01d8. The cold branch checks again after
  scanning. Each slow path passes vtable 0x63fe250 (method 0x1568980),
  std sync/once.rs:219:20 and the same cell at 0x64f01c0 to the
  0x64df9f0 slot. This fits forcing a LazyLock. The string payload
  models the 24-byte storage. Its actual type and initializer remain open.
* The cold path starts the clock, passes a zero record, context +32
  and 1,000,000 to the scan, then processes only 2048 bytes of the
  returned record. The two counters lie outside the digest input.
  The probe's BLAKE3 platform detection, update and finalize relocations
  correspond in order to slots 0x64df488, 0x64df510 and 0x64df518.
  After the second clock read and subtraction, the constructor copies
  the scanned record to the result. Neither elapsed time nor the
  32-byte digest goes into that copy.
* The call-frame instructions after the four-byte LSDA pointer agree
  after trailing zero padding is removed. The verifier checks each
  function's own extent separately. LSDA bytes differ. Decoding all
  ten call-site ranges gives the same landing-pad choice and action
  for each of 18 calls in order. Update and finalize use a jump two
  bytes before the common context cleanup. Scan and the three Once
  calls land directly on it. A throw from the destructor selects
  action 1 at cleanup +19. CIE/personality identity remains open.

## Comparison and limits

[probe.rs](probe.rs) uses opaque context words and external scan,
initializer and drop contracts. The same probe is diagnostic for all
three functions. Two builds reproduce the section, relocation rows,
FDE and LSDA. Each comparison is an extent mismatch, 718 B versus
736 B. The probe saves the record pointer before the cached guard
and advances it after the first copy. The targets preserve it only
on the slow path and advance it before copying. Two slow paths use
rsp+0x888 where the probe uses rsp+0x10. Disabling common instruction
sinking kept the two copy paths separate. The original build flags
remain unknown. There are zero raw or relocation-qualified matches,
no registrations and no gate change. The inferred helper roles do
not establish transitive code, linkage, vtable or data identity.
Next test the ownership and inlining boundary of the cached payload.

## Reproduce

From the repository root with rustc 1.95.0, Python 3.12, pyelftools
0.33, Capstone 5.0.7 and cached dependencies. The verifier builds
only blake3 1.7.0 and its dependencies from the existing locked
RE-010 shared-hash harness, then compiles the probe twice with the
flags in [offline.log](offline.log). The linker allows unresolved
external boundaries. Neither the probe nor the capture is run.
Each single-bit displacement change must fail the destination vector.
The two immediate controls change batch size and checksum width.

```sh
p=research/work-items/RE-009-i3923-abci-checkpoint-constructors
python3 -B "$p/check.py" >work/ctor-replay.log
diff -u "$p/offline.log" work/ctor-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3c27f30 --stop-address=0x3c287d0 artifacts/node/115/hl-node
```

Initial capture used the same Python command with `--record`.
