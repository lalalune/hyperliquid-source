# RE-012 #3921 | When does the vault reader advance a waiter deadline?

Info API, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base 1b666c8e873b923cd85eaa2c55a6a74fc66b97b3.
Changes here and in src/node115-info-vault-summaries-select/l/examples/wake_clock.rs.
The previous wake-first-match replay only supplied equal timestamps.
This independent Rust example models normalized readings with an initial
deadline of (10,50). It leaves the production selector untouched.

## Reproduce

Linux x86-64, Python 3.12.3, GNU readelf 2.42 and rustc 1.95.0
(59807616e). From the root run

```bash
p=research/work-items/RE-012-node115-vault-summaries-cache-read/wake-clock
bash "$p/run.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The parent builds the locked release selector twice offline. run.sh builds
the standard-library-only model at opt levels 0 and 3 with checked overflow.
Only source builds execute. The synthetic read uses the previous packet's
local atomic model and clock and syscall boundaries.

## Evidence

- Change types: non-ui
- Runtime logs: offline.log records the ELF digest, FDE ranges and hashes,
  slot resolutions, two byte/successor traces, then first index, input
  (seconds,nanos,state), Rust output, observed bucket words and response
  row hash or overflow edge. No compiled byte comparison or relocation masks.
- Proof of change: payload call 0x2a4ab18 reaches FDE [0x5bb2110,0x5bb2436).
  At ELF VAs 0x5bb2290 and 0x5bb22ea signed seconds decide first (JLE
  0x5bb22f0), with unsigned JA for equal seconds at 0x5bb229a.
  Strictly later readings advance the dword at bucket+40 via shifts
  13 left, 17 right and 5 left with XOR. At 0x5bb230f the product
  by 1125899907 shifted right 50 gives the quotient by one million
  for u32 inputs. The excess numerator per unit is 157376 over
  2^50 millionths, so even at u32::MAX it adds less than one millionth.
  The remainder adds to the reading. At one billion nanos the increment
  carries and JO at 0x5bb232f can reach 0x5bb23f6 with state advanced,
  deadline unchanged and both locks held. Otherwise +24/+32 take the
  normalized reading. Deadline is an inferred role.
- Test results: per build both list shapes agree on 22 normal returns
  and two overflow edges across 12 readings. Seed 1 gives 270369,
  distinguishing 999729630, 999729631 and 999729632. Six mutations
  rejected cover signedness, equality, shift, quotient, carry and overflow.
  The first harness run assumed zero scratch bytes. The parent uses 0xa5.
  The replay checks all three fields first and uses original scratch bytes
  for the parent's comparison of remaining fields.

No complete scheduling model, panic handling, compiled identity, registry
or gate claim. Next trace both clock calls through 0x5c842e0 to the import.
