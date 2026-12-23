# RE-007 #3916 · risk 11 · returning selected-row reports

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Boat could not refresh past a missing Git object 4a0ae78878. The assigned
paths had no diff against origin/main 668936e31c520e6c4940a0b963c5bbdc6ecee29a.
Offline work only. New Rust and verification code are MIT.

## Question and change

What must the selected-row caller read and report if the diagnostic returns?
The three point APIs in src/node115-margin-row/lib.rs stop at diagnostics
or begin with independent fields. input_only_driver.rs consumes that point
fixture. The two unit and four adversarial tests cover standalone arithmetic.
The crate is no_std with core only. This change keeps those APIs and connects
maintenance and backstop to a SelectedRow reader and report sink. No build
graph changes. trace.rs supplies an observable reader that swaps fields at
each report. verify.py compares ordered accesses, event payload and return
value with the static paths and writes the results in offline.log.

## Observations in unrebased ELF VAs

There are zero catalogue seeds. The verifier checks the indexed FDEs against
.eh_frame (common zPLR CIE, PC-relative signed start and four-byte range),
catalogue body hashes, complete Capstone decoding and direct jump boundaries.
The two registered consumers have 43 + 35 raw differing bytes across 748
bytes. RE-007-i3916-risk-rebuild-margin-operands independently placed all
but three Location fields (12 bytes). This packet uses those actual xrefs
for behavior only. No masks, placement credit or new registerable bytes.

* Maintenance at 0x38b5592 reads L from end-8, divides by twice L, then
  subtracts D at end-16. Either DIV width can lead to 0x38b55b8 on borrow.
  XOR EAX,EAX and the epilogue follow without a reload.
* Backstop at 0x38b53e3 tests the sign bit before reading L or D. The taken
  path calls at 0x38b546f, sets RBX to MAX, then loads L and multiplies
  4L by D. Both MUL overflow paths select MAX silently. Subtracting any
  saturated product from MAX cannot borrow, so a second report is impossible.
* Otherwise doubled N minus the saturated product may borrow. EBX is cleared
  before 0x38b5411. After normal return 0x38b5417 reads only L. The resulting
  zero dividend takes the narrow DIV path. The Rust reader preserves the read
  and returns zero under the existing nonzero premise.
* All three calls clear EDI and use RSI Location 0x646e398. Two RELATIVE
  records resolve the file and GOT slot 0x64e4ea8. On the recorder fast path
  0x4524e7e..0x4524ea7 the 16-byte file slice and four-byte line are copied
  and DIL is widened before calling 0x3cded00. Thus the sink receives key 0,
  l1/src/qtys/impl_ntl.rs and line 26. Column 1 is outside the copied bytes.
  See RE-001-node115-overflow-event-identity for the map interpretation.

## Replay from repository root

```sh
make doctor
make verify
p=research/work-items/RE-007-node115-part-risk-11-proof
s=src/node115-margin-row
for profile in '' --release; do
  cargo +1.95.0 test $profile --locked --offline -j2 --manifest-path $s/Cargo.toml --target-dir work/r11-target
done
rustfmt +1.95.0 --edition 2021 --check $s/lib.rs $p/trace.rs
python3 $p/verify.py >work/r11-replay.log
cmp work/r11-replay.log $p/offline.log
(cd $p && sha256sum -c MANIFEST.sha256)
```

Doctor and verify exited zero on the base. Six tests passed in each profile.
The log records tool versions, decoded target excerpts and the optimized
client's selected symbol in hex with its actual ELF RELA table. The probe
includes trace instrumentation. It is not a native ABI or byte match.
Rust flags are in verify.py, including overflow checks and one codegen unit.

The static comparison uses hand-derived arithmetic and branch predicates,
following decoded edges and collecting actual memory operands and calls.
No captured code runs. 33,660 input rows (including repeated boundaries)
span all 255 nonzero bytes, both DIV widths, doubling, quotient and product
thresholds. All match. A corrupted Location line disagrees 23,197 times.
Removing the reload in a separately compiled source copy loses 7,905 traces
with no numeric differences. Reading both fields before doubling loses
6,120 traces including 3,568 numeric differences. An initial string-only
reload control incorrectly tested a prefix before stripping the numeric
result and failed its positive mismatch assertion. Compiled mutants replace it.

Field changes are sensitivity controls, not evidence the recorder mutates
a live table. The reader assumes stable fields between reports and valid
nonzero leverage throughout. This covers normal returns only. No lookup,
unwind behavior, live mutation, map integration or full risk gate is claimed.
A next step is to connect the event sink to the foundation recorder with
an explicit original Site when its crate-private record_at is available.
