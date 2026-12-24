# RE-007 #3916 · side_margin_sink caller placement on Linux x86-64 #115

Worker new23-child-risk-059, tested base 7f21f18d2f99514a8d8d5c84635931ecb883bada.
Target artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Question and observations

Can other risk callers predict the unresolved sink, lookup and location fields of
node115-risk-side-margin-swap-4483920? The original RE-007-i3916-risk-side-margin-swap
packet recorded destinations and masked 48 bytes. The registered risk row has
608 raw equal bytes. This packet tests placement independently of its records,
target displacements and masks. The four new files are this report, verify.py,
offline.log and the checksum manifest. No registry or shared source edits.

The existing side_margin_l1 path dependency on ../sink emits one reserved and
three quantity_alert GOTPCREL references. The predicate at the reserve reader
0x447c453 supplies the slot for the first. Four aggregate update calls in
0x4483500 agree on one alert slot. Their peer function also supplies the
impl_ntl and impl_sz locations. The adjacent resting-side reader 0x4483860
supplies the three direct map helpers, bounds panic slot and map location.
The three peer FDEs are disjoint from [0x4483920,0x4483baa).
See offline.log for peer instruction addresses, RELATIVE destinations, helper
FDE lengths, compiled caller hex and all relocation fields.

The verifier reads .eh_frame and follows local branches from each entry,
assuming calls can return. It checks the caller's JNE to the zero result and
that each predicted field ends a reachable call or LEA. For each ELF RELA
entry it compares signed little-endian S + A - P using the peer slot, direct
entry or location as S. No machine code is rewritten. Location identity uses
the compiled path relocation plus line and column. An initial whole-section
path read failed the length check because rustc pooled strings. The replay
uses the string addend and checks length before reducing only the vendored
IndexMap path to indexmap/src/map.rs. Absolute path bytes remain unproved.

## Evidence

- Change types: non-ui
- Test results: make doctor and make verify passed before editing. Two independent
  offline builds produced identical logs. All 602 non-field bytes and 48 predicted
  bytes agree. Six field bytes already agreed raw. Three controls rejected a
  flipped bit in the compiled object's first RELA addend, an alert slot substituted
  for the predicate, and a notional location substituted for size.
- Proof of change: candidate for coordinator review of existing caller placement,
  42 raw differences explained, zero residual. No additional function coverage.
- Runtime logs: offline.log records static checks only. No captured code ran.

Replay from repository root with Python, Capstone, pyelftools and Rust 1.95.0
on x86-64 Linux. The verifier runs cargo +1.95.0 rustc -q --release --offline
--locked -j 2 -p side_margin_l1 -- --emit=obj in src/node115-risk-side-margin-swap.

```sh
p=research/work-items/RE-007-node115-new23-child-risk-059-proof
mkdir -p work
python3 "$p/verify.py" > work/059replay
cmp work/059replay "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Inferences and limits

Helper names follow registered source roles. Peer selection assumes the same
helper specializations and location sharing across these callers. The exact
field predictions test that assumption. The child remains an opaque stand-in.
No predicate implementation, overflow effects, unwinding behavior, whole-link
equivalence or gate change is claimed. Boat's automatic upstream update aborted
with unrelated working tree differences. The caller source, FDE tool and
registration were unchanged between base and inspected origin/main
ad6844e07f14ab6dfd197ca8284240c0fc5a440e. Integration and full suite remain
with the reviewer.
