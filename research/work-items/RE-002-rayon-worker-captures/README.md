# RE-002 #11387 #3929 · Rayon worker dispatch for two fee scans

Foundation / vendored-crates. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 70cb1c7e80. Can the published rayon-core 1.12.1 scheduler
reproduce the 136-byte and 200-byte dispatches and their queue paths?
Static comparison only, without running either binary.

## Evidence

The [maximal split](../RE-004-i3913-fees-rebuild-maximal-dispatch)
and [classifier](../RE-004-i3913-fees-ownership-split-tls) give the
capture sizes and control flow. [worker.py](worker.py) checks the
direct calls within actual caller FDEs and compares complete STT_FUNCs.
All addresses here are ELF VAs with exclusive ends. The old wave2
candidate used 184 bytes and missed offsets +10, +94 and +112 in both
windows. These fields select stack reservation, release and copy size.

| Call | in_worker | Copy | Same registry | Cold | Cross |
|---|---|---:|---|---|---|
| 0x44ec4e8 | 0x3b917f0..0x3b91898 | 136 | 0x3b87660 | 0x3f13ab0 | 0x3b90750 |
| 0x3ec0157 | 0x3b91980..0x3b91a28 | 200 | 0x3b88a60 | 0x3f143a0 | 0x3b90170 |

[records.json](records.json) gives references and helper comparisons.
[bodies.bin](bodies.bin) contains four unplaced object functions.
Each positive has 138/168 raw and 137/137 fixed bytes equal, matching
CFI after trailing zero padding and no LSDA. Six four-byte PC32, PLT32
and GOTPCREL fields plus the seven-byte GOTTPOFF relaxation at +17
account for 31 bytes. The immediate replaces a load into the same r12
(`4c8b2500000000` to `49c7c478fbffff`, fs offset -1160).
The comparator rejects a changed register, missing TLS field, shifted
window and first-bit change.

The zero TLS path calls 0x5bbc210 via slot 0x64e4e70 and reloads TLS.
That 242-byte global_registry has 196 raw and 178 fixed bytes equal.
If still zero, the capture goes through memcpy (GLOB_DAT 0x64df508).
Object and probe ELF point to a shared LocalKey callback. Target
RELATIVE 0x6474550 points at 0x3ced370. Its two LOCK_LATCH TLS
relaxations use -1176. The callback has 45/60 raw and 42/42 fixed bytes
equal. Distinct linked dispatchers retain the corresponding three direct
calls each. No additional helper registration.

## Implementation and controls

[main.rs](main.rs) passes two owned arrays and a bool into rayon::join.
[lib.rs](lib.rs) supplies independently authored placeholder callbacks
returning a pair of 32-byte three-way rows, two arms owning byte buffers.
This exercises the observed layout and cleanup. Application decisions
are outside the comparison. The probe follows the
[Rayon lock and release settings](../RE-002-rayon-list-complete/probe)
with rustc 1.95.0, ThinLTO, opt-level 3, overflow checks, 16 CGUs and
save-temps. [words.rs](words.rs) replaces the bool with a full word.

* Both inputs produce identical dispatcher code per extent. With bool,
  both 474-byte cold paths qualify (412 and 411 raw, 410 fixed each),
  as do both 475-byte cross paths (420 raw, 419 fixed each). Each
  has 56 matching LSDA bytes. With full words they grow to 477 and
  494 bytes respectively. The results support an available invalid
  bit pattern for the Option around the closure. The nominal field
  remains unknown. A probe bool cannot establish its position or type.
* Same-registry join closures remain different at 1306 versus 1465
  and 1354 versus 1328 bytes. Full application callbacks, recursive
  references, TLS assignment, CIE, LSDA boundaries and placement
  remain open. No gate change. Next test the classifier's actual
  left and right split fields against 0x3b88a60.

## Reproduce

Use fresh work/i28worker-a and -b and cached locked dependencies.
[build.sh](build.sh) compiles each variant twice with five jobs.
[offline.log](offline.log) includes tool versions.

```sh
p=research/work-items/RE-002-rayon-worker-captures
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/worker.py" --replay
bash "$p/build.sh"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import sys,capstone,elftools;print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
python3 "$p/worker.py"
python3 "$p/register.py"
python3 -m unittest tests.test_audit_i3929_harness_same_extent_wave2_115
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Regenerate with worker.py --write, register.py --apply and make catalogue.
