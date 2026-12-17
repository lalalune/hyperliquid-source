# RE-011 #3917 deposit vote return image on Linux x86-64 node #115

Target `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. The submission commit
contains the tested source and packet. Scope is `src/bridge/src/deposit_votes.rs`
and its new `native.rs` submodule.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on the base. Python 3.12.3,
Capstone 5.0.7 and rustc 1.95.0. The bridge suite passed 138 tests with
zero failures and zero ignored. The existing global-constants dependency
warned about an unused import. Replay from the repository root with assertions enabled.

```sh
p=research/work-items/RE-011-node115-part-bridge-06-proof
cargo +1.95.0 test --locked --offline -j2 --manifest-path src/bridge/Cargo.toml --target-dir work/b6target
python3 "$p/verify.py" > work/b6-replay.txt
cmp "$p/offline.txt" work/b6-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: the earlier RE-011-node115-bridge-deposit-votes packet and
machine.rs model cover outcomes and state. Recorded collapses several paths.
The new Rust vote_into exposes which bytes survive each path for the two
callers. It uses the bridge machine amount constants and state success code.
The event wire codec in eth_event.rs is separate from the native input.
DepositStore isolates lookup and tracker dependencies. No new crate dependencies.

Runtime logs: [offline.txt](offline.txt) contains the verifier output including
selected raw instruction bytes and both mutation outcomes. Each displayed
case gives the lookup/report/vote trace (F/R/V), bytes 0..4 and 8..16 in
hex, and byte 64 in decimal for the first fill. Hashes include both fills,
with three ASCII trace bytes followed by all 104 result bytes per case.

## Observations

The authenticated .eh_frame extent [0x44d6400,0x44d667c) contains 636 bytes.
Both indirect calls resolve through R_X86_64_RELATIVE slot 0x64e6a30.
The handlers read the status at rsp+0x40 and rsp+0xd0 respectively,
then load the byte 64 bytes later and compare it with 6. All internal jump
targets land on decoded instructions. The static x86_115 interpreter visits
all 146 instruction addresses across the fixtures. No captured program runs.

* The amount check precedes event type and the inclusive pruning bound.
  0x154 retains the amount at +8, 0x39 writes zero and the rejected tag at
  +2 and +3, and 0x2f and 0x2e write only the low word.
* On a miss the call at 0x44d660b forwards six 16-byte chunks to +8..+103
  including the tracker's own marker. A hit checks the report first. On
  acceptance 0x44d65d7 calls the same tracker but 0x44d65df stores only
  6 at +64 alongside success 0x1a2. Both paths preserve +2..+7.
* In-memory corruption of JBE to JB lets equality pass. Changing the late
  marker immediate to 5 changes the result even with unchanged success.
  Both diverge from Rust. Complementary 0xa5 and 0x5a fills test preservation.

## Interpretation and limits

Names and the meaning of 6 as no decision follow the prior deposit evidence
and caller branches. The checker hooks the four direct helper targets listed
in the log, checks key/report bytes and forwarded arguments, and supplies
synthetic results. F includes the inline empty-root check. Input padding and
tracker replies are synthetic byte patterns, with no claim of valid serialized
state. The probe links the actual bridge rlib. This is a standalone native
step before crediting, with authorization supplied by the caller. It does
not integrate a concrete native store or prove helper internals, signing,
whole-chain behavior or compiler identity. No normalization or identity
registration requested. The catalogue had no overlapping window, the seed
list was empty and the FDE index row was 81816. No gates changed.
