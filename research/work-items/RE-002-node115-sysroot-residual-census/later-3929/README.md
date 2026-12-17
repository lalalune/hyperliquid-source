# RE-002 · #3929 · Later FDEs in the #115 sysroot residual census

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [before run](before.log) on `7c58552bd0a6955801cad90dc9f04465bb074898`
blocked the census replay in two places. The registry covered 124 historical
residuals where the test expected 77. Nine overlapping transport records
also omitted the optional relocation field, raising `KeyError`.

## Address and byte checks

The [offline comparison](comparison.log) lists all affected ELF virtual
addresses, FDE pointers, lengths, target digests and byte counts. The
77 addresses and IDs at `551aa993f8a7ea028d852867657d49ceb1894d23`
all survived. The first 27 additional observations at `22a244d57f` comprise 24
[peer copies](../../RE-002-node115-deps-wave-copies/comparison.json) and
three [sort bodies](../../RE-002-i3929-sysroot-sort-vdq-census/census.json).
The next 20 come from the root-set, staking decoder and priority range packets.
The original verdicts remain unchanged for all 47 observations. They
include 19 non-sysroot cases and 28 undetermined cases.

| Source | FDEs | Equal bytes | Fields still masked | Equal outside masks |
| --- | ---: | ---: | ---: | ---: |
| Peer copies | 24 | 6,722 / 6,992 | 73 | 6,700 / 6,700 |
| Sort | 3 | 4,200 / 4,342 | 40 | 4,182 / 4,182 |
| Root sets | 17 | 15,324 / 16,276 | 238 | 15,324 / 15,324 |
| Staking decoders | 2 | 4,143 / 4,388 | 62 | 4,140 / 4,140 |
| Priority range | 1 | 415 / 431 | 4 | 415 / 415 |
| Transport | 9 | 1,364 / 1,364 | 0 | 1,364 / 1,364 |

The separate [transport comparison](../../RE-012-i3911-transport-bound-relocations/comparison.json)
replaced nine earlier census candidates. Applying its 38 recorded bindings
to the archived bytes reproduces all nine target bodies. The test handles
the absent mask like `tools/byte_progress.py`, checks the exact nine
addresses and evidence path, and keeps the source-to-target digest checks.

## Reproduction

Run from the repository root with the authenticated artifact. The baseline
and corrected runs used CPython 3.14.10 in a scratch copy with only the
test file changed. Logs omit the absolute scratch prefix in tracebacks.

```sh
sha256sum artifacts/node/115/hl-node
make index fde-index
python3 -I -B tests/test_sysroot_residual_census_115.py -v
```

To repeat the static check, join the previous and current registry shards
and inline rows to `../residual-verdicts.json` by FDE start for verdicts
other than std. Verify each new range against `work/index/node-115-fde.tsv`
and the signed start displacement and length at FDE +8 and +12. Read
target bytes at VA minus the .text address plus its ELF file offset.
Check the source and evidence file pins in `research/byte-windows.json`
and slice each source at its registered byte offset. Only the four-byte
fields in each referenced relocation list are masked. For transport,
start from the prior candidate and write each little-endian bound value
minus field VA plus addend before comparing without a mask.

In a disposable copy, changing 0x29493a0 to 0x29493a1 or 0x475f000 to
0x475f001 in the new expectations rejects the [copy](control.log) or
[transport](transport-control.log) set respectively. The [restored run](after.log)
passes all 11 tests. This checks existing evidence only. The unresolved
relocations and component attribution remain open. No coverage or gate
changes, captured execution or independent compiler rebuild.
