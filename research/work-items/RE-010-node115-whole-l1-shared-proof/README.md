# RE-010 #3914 · Three scaled EVM callbacks interleaved with chain initializers

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Packet-only change to probe.rs, verify.py, offline.log, README.md and MANIFEST.sha256.

## Observations

The mapped inventory brackets 39 residual FDEs. Three lie between the initializers described in src/l1-shared/src/chain_ext.rs. The earlier RE-011-node115-evm-scaled-precompile-selector-identity and RE-021-scaled-precompile-route-115 packets identify selector records. The live selector crate uses placeholder callbacks. This independent Rust object supplies three callback bodies and links their actual consumer and dependency references.

|Key|Descriptor|Callback VA|Bytes|Fee arguments|GOT|Registered destination|
|---|---|---|---:|---|---|---|
|06|0x6492f80|0x46e8790|14|150|0x64eaec8|run_add 0x5c15e20|
|07|0x6492fa8|0x46e7fe0|14|6000|0x64eaec0|run_mul 0x5c16080|
|08|0x6492fd0|0x46e87a0|20|34000, 45000|0x64eaed0|run_pair 0x5c162b0|

The verifier reads the shared CIE encoding and four raw .eh_frame FDEs. It compares the entire selector at 0x46a0eb0, checks all seven equality branches and RIP-relative record addresses, compares 280 file bytes including padding, and checks seven RELATIVE callback addends at +24 separately. Each new leaf moves the fourth argument into the fifth or sixth register, sets fee arguments and ends in one indirect jump. Each run symbol binds to a catalogue raw-equal revm-precompile body by label and target hash and has one RELATIVE GOT slot. No dependency rebuild is credited.

Two builds yield identical objects. Before placement the three shims match 36/48 bytes and the selector matches 213/241. Apply S+A-P for seven PC32 fields and GOT-slot+A-P for three GOTPCREL fields, each four bytes with addend -4. After placement all 289 bytes agree without masks. The selector is already registered. Swapping two actual callback addends or two GOT addends in memory fails at separate checks after digest verification.

## Attribution and limits

Recommend the three new windows (48 bytes) for evm, excluding them from l1-shared on positive consumer and callee evidence. The ABI probe uses an opaque aggregate to model a hidden return pointer. Its size, Rust types, fee names and original build graph are hypotheses. Four external callbacks are address bindings only. No runtime, full caller graph, whole ELF or exclusive source ownership claim.

Of 229 mapped extents, 136 coincide with shared implementation comparisons, four with other implementation comparisons and six with dependencies. Nine additional shared implementation windows outside the snapshot bring the live total to 145. Three shared-tagged rust-alloc rows (1,450 bytes) are separately accounted for under dependencies. Of 83 without exact comparisons, these three have evidence for exclusion, leaving 80 for further reconciliation. These counts describe a snapshot. The remaining bracket leads, mixed inline contexts, nine additional windows and mapped outbound calls still require ownership and comparison review. No module denominator or gate change follows.

## Evidence

Change types: non-ui

Test results: From repository root on Boat Linux AMD64 run the following. The verifier compiles with rustc +1.95.0 --crate-type lib -O -C panic=abort --emit=obj probe.rs twice in temporary work directories. No captured code runs.

```sh
p=research/work-items/RE-010-node115-whole-l1-shared-proof
python3 "$p/verify.py" >work/shared-replay.log
diff -u "$p/offline.log" work/shared-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: All three unregistered full FDEs now compare through their selector records and tail targets. Registry counts and overlaps in replay output may change after integration.

Runtime logs: [Offline comparison and negative controls](offline.log)
