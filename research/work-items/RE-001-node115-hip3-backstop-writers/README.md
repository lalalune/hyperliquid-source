# RE-001 #3929 · HIP-3 backstop deposit writers

Component dex-registry. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Two complete .text FDEs with empty S3 attribution on 2c7ce7ddcd.

| Writer VA, end exclusive | Sink | Import limit | Raw equal | Equal outside fields | CFI rows |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x5360a20..0x5360afe | Borrowed | 50 | 205/222 | 202/202 | 11 |
| 0x5360d60..0x5360ebe | Owned | 100 | 337/350 | 334/334 | 12 |

## Caller evidence

The [borrowed](../RE-007-node115-dex-registry-identity-batch-4/README.md)
and [owned](../RE-001-i3920-dex-registry-relocations-wave2/README.md)
DexMetadata encoders load `hip3_backstop_liquidator_state` at 0x928e56.
The [field wrappers](../RE-007-node115-dex-registry-identity-batch-5/README.md)
connect them to the two writers.

* 0x549d654 loads the key. 0x549d66d calls 0x5271670, which calls
  0x5360a20 at 0x52716a2. The writer uses `user_to_deposit` at 0x924e2c
  and calls 0x5297a60 at 0x5360ab4.
* 0x549db58 loads the key. 0x549db71 calls 0x52706f0, which calls
  0x5360d60 at 0x5270722. Two immediate stores at destination offsets
  7 and 0 spell the same 15 bytes. 0x5360dfe calls 0x52cce80.
* Both sequence helpers reach the tuple writer 0x5310810 at 0x5297bd0
  and 0x52ccf8d. The insertion-ordered user and deposit pairs in
  [replies.rs](replies.rs) follow the [reader evidence](../RE-007-node115-dex-registry-identity-batch-10/README.md).
  The bodies alone do not identify every element type.

## Comparison and limits

The [unlinked sections](objects.bin) agree on 542/572 raw bytes and
536/536 outside nine compiler RELA fields. [Records](records.json)
retain raw differences, symbol and field offsets, edges and CFI rows.
The verifier decodes every linked destination and checks PLT32 call
roles, the PC32 string bytes and all four-byte fields with addend -4.
Interpreted readelf frame rows agree after whitespace and relative PC
normalization. Neither writer has an LSDA. Flipping one bit at each
byte or truncating either body rejects all 574 cases.

These import limits are probe settings. Under limit 100 the borrowed
trial gave 410 bytes and under 50 the owned trial gave 368. The selected
collect_seq functions still measure 1100 vs 1165 bytes at 0x5297a60
and 972 vs 777 at 0x52cce80. No helper credit. Pretty JSON at
0x5360b00 remains open with 516 and 518 byte trials vs 607. No claim
about the linked unwind encoding, whole component or acceptance gate.

## Reproduce

Use rustc 1.95.0 on Linux x86-64, Python 3, Capstone, pyelftools and
GNU readelf. [build.sh](build.sh) uses the existing locked batch 4
dependencies and batch 10 indexmap 2.7.1. Only static analysis was used.
Initial capture used --record followed by --register and make catalogue.

```sh
set -eu
p=research/work-items/RE-001-node115-hip3-backstop-writers
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/deposits-a work/deposits-b; do
    python3 -B "$p/replay.py" --check "$d" >"$d.log"
    diff -u "$p/offline.log" "$d.log"
done
objdump -d -Mintel --start-address=0x5360a20 --stop-address=0x5360ebe artifacts/node/115/hl-node
```
