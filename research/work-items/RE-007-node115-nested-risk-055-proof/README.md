# RE-007 #3916 · Predicting the #115 hold-release call fields

Worker nested-risk-055, risk. Linux x86-64 node #115 only,
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `b7c77ee10c6e5eb5212efa3bbcd372419c3abc8e` plus the files in
this manifest. MIT verifier. Changes confined to this packet.

## Result and prior evidence

The [release comparison](../RE-007-node115-risk-spot-hold-release/)
resolved destinations from the release operands. This test predicts all
nine fields **without using those operands as inputs**, including the
two external calls and the reporter data pointer. It compares a fresh
317-byte object section to the registered FDE. Of 36 relocation bytes,
31 differ before placement. The other 281 bytes agree. All nine signed
displacements agree with the independent predictions. No bytes masked,
no machine code rewritten. Coordinator candidate for stronger placement
evidence on `node115-risk-spot-hold-release-3c0daf0` only. Zero new
memberships, raw-equal windows or gates.

## Observations

* The [unlink wrapper](../RE-006-i3915-orderbook-ownership-release-dispatch/)
  at 0x58e1400 calls through RIP-relative memory at 0x58e1dda. Following
  the dynamic RELATIVE gives the placement base 0x3c0daf0.
* The [accounting peer](../RE-007-node115-spot-clearinghouse-accounting/)
  at 0x3bfa910 supplies six direct destinations in instruction order
  through 0x3bfaa4a. These are static sites on different paths. In
  particular, the path subtracting from balance +8 at 0x3bfaa14
  skips its reporter on no borrow. Fallthrough loads RSI from the
  address expression at 0x3bfaa19, clears EDI and calls at 0x3bfaa24.
  These two references supply the location and reporter slot.
* The reservation peer 0x3c0de20 inverts the flag, calls at 0x3c0de53
  and branches past reservation unless the result tag at +8 equals one.
  This gives the conversion slot. The three data addresses have unique
  RELATIVE entries for their respective addends in .rela.dyn.
* The inferred binding maps the six Rust symbol roles in the rebuild to
  the six accounting sites, and the two undefined ext symbols to the
  two peer GOT slots. The PC32 location uses the peer's location address.
  For each actual ELF relocation, compare little-endian S + A - P,
  with S the peer destination or slot, A the object's -4 and P the
  inbound base plus the field offset. The verifier reads the release
  body only after forming these predictions. All extents come from
  decoded .eh_frame entries checked against the index. Six complete
  bodies have instruction-boundary and local jump checks. Direct helper
  extents and hashes alone establish no helper semantics.
* At release +0x11b the predicted PC32 points to 0x6487478.
  The [recorder](../RE-001-node115-overflow-event-identity/) at
  0x4524e40 passes the first 20 location bytes via RCX to 0x3cded00
  with map 0x64fdb08 and kind zero on this borrow edge. Thus the shared
  file and line reach the same insert boundary for both hold debits.
  The column is outside that copy. The source object's R_X86_64_64
  path reference resolves to **src/main.rs:103:9**, while the target
  location resolves to **l1/src/qtys/impl_wei.rs:6:1**. Even the
  recorded 20-byte projection differs. Placement does not resolve
  this data mismatch.

## Limits

`src/node115-risk-spot-hold-release/ext/Cargo.toml` has no dependencies.
Its black-box reporter and checked product are build probes. In particular,
the [conversion](../RE-004-i3908-b3-balance-and-spend-values/) has
a scaled R9 arm as well as R8 times R9. The shared main's parameter names
do not prove which word is size. The peer mapping is a tested hypothesis
selected with prior knowledge of these functions. No independent link,
helper implementation, unwind equivalence, runtime or whole-node claim.
No captured code executed. The seed catalogue has no address seeds.

## Evidence

Change types: non-ui

Test results: Run from the repository root with the authenticated index.
The verifier invokes Cargo +1.95.0 rustc -j2 offline, locked, release,
bin spot_release, --emit=obj in the existing workspace using a temporary
target directory under work/. The log includes input hashes, tool versions,
object hex, actual relocation symbols, helper hashes and raw differences.

```sh
p=research/work-items/RE-007-node115-nested-risk-055-proof
python3 "$p/verify.py" > work/055-replay.log
cmp "$p/offline.log" work/055-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
make doctor
make verify
git diff --cached --check
```

Proof of change: Swapping the symbol indices in the first and last real
ELF64 Rela records in memory leaves the entire code section identical.
The symbol binding check rejects the resulting object. The original
checkout 9db3ecb8ae failed make verify on the unrelated packet digest
for src/exchange/src/perp_trade_limits.rs. Refreshed main 91fcc29cc4
passed without a local fix.

Runtime logs: [Offline comparison and control](offline.log).
