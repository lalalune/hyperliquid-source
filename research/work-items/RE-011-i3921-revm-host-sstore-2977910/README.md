# RE-011 #3921: node #115 0x2977910 and 0x2977cd0 are revm-context 41.0.0 Host::sstore_skip_cold_load of Context, equal outside relocations

- Component: evm (revm host for HyperEVM execution). Dependency: vendored-crates (published revm-context 41.0.0,
  unmodified). Allocated to info-api-p01 by address proximity only; no first-party info-api credit.
- Target: Linux x86-64 node #115, artifacts/node/115/hl-node,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Addresses are ELF virtual addresses,
  ends exclusive. The node is never executed.
- Scope: the complete .eh_frame FDEs 0x2977910..0x2977cc4 and 0x2977cd0..0x2978084 (948 bytes each). Excluded: the
  callers, the callees sload_concrete_error (0x4e33680, 0x433bcf0) and RawVec::grow_one (0x43bc980), and data.

## Result (observation, offline.log)

verify.py --rebuild --self-test builds harness/ with rustc 1.95.0 and prints

    PASS: 2 FDEs, 1896 B compared, 1864 raw-equal, 32 relocation bytes, 0 other differences
    8 negative controls rejected

Relocation fields are masked in the comparison; their node destinations are decoded and must give one address per
symbol (records.json); none were filled from the target. The two bodies bind to these GOT slots:

| GOT slot | points to | symbol in the rebuild |
|---|---|---|
| 0x64dfa78 | 0x64ffe90 | foldhash::seed::global::GLOBAL_SEED_STORAGE |
| 0x64e6cf0 | 0x43bc980 | RawVec of JournalEntry, grow_one |
| 0x64e6d90 | 0x4e33680 | JournaledAccount::sload_concrete_error (copy at 0x2977910) |
| 0x64e6d98 | 0x433bcf0 | JournaledAccount::sload_concrete_error (copy at 0x2977cd0) |

Direct callers (verify.py checks the exact call sites): 0x2994a8e and 0x2994ada call 0x2977910; 0x299458e and
0x29945da call 0x2977cd0. Each caller has two call sites, which fits the revm-interpreter SSTORE handler (Berlin path
sstore_skip_cold_load, older path Host::sstore, which calls sstore_skip_cold_load with false).

## Source

revm-context 41.0.0 src/context.rs, impl Host for Context:

    fn sstore_skip_cold_load(&mut self, address, key, value, skip_cold_load)
        -> Result<StateLoad<SStoreResult>, LoadError> {
        self.journal_mut().sstore_skip_cold_load(address, key, value, skip_cold_load)
            .map_err(|e| { cold_path(); let (ret, err) = e.into_parts(); ... ret })
    }

with Journal::sstore_skip_cold_load, JournalInner::sstore_assume_account_present (get_account_mut, foldhash probe
of the state map, touch_account pushing journal entry 2) and JournaledAccount::sstore_concrete_error (journal
entry 8, StorageChanged) inlined.

## What the build needs (observations from probe builds; the last one is recorded in offline.log)

1. revm-context features optional_block_gas_limit, optional_eip3607, optional_no_base_fee and the 24-byte lazy local
   context of RE-002-i11389-revm-optional-cfg: Context.journaled_state at +0x270 (the harness prints it), the state
   map at +0x338, the database at +0x398, as in the node. With the default LocalContext the journal sits at +0x288.
2. The state map hashes with foldhash (global seed slot 0x64dfa78); the larger RE-002-i11389-revm-optional-cfg
   workspace hashes this map with an Fx-style hasher instead, so this harness depends on revm-context alone.
3. -Zshare-generics=yes for the binary and the small upstream crate harness/up (harness/sg.sh, RUSTC_BOOTSTRAP=1):
   the node calls sload_concrete_error and grow_one through the GOT and copies the 32-byte key before the call.
   Without it (control_no_share_generics.py, offline.log) the build makes a 711-byte body with direct calls, not 948.
   harness/up must not instantiate HashMap::get_mut itself, or the binary reuses that one and stops inlining it.
4. A caller that is generic over H: Host with two call sites (handler in src/main.rs). A concrete caller lets the
   MIR inliner inline the host method; a function-pointer static keeps the C convention and adds mov rax,rbx
   before the return, which the node does not have (internal fastcc function).

## Inferences and unknowns

- Inference: the two copies are the same method for two database types whose error type is uninhabited (no error
  store on the sload error path, a single error tag 2). The second database here, EmptyDBTyped of up::Never, is a
  stand-in: the method only uses the address of the database (+0x398), so its type does not show in the bytes.
- Inference: -Zshare-generics reproduces how the node shares these instances between crates; which flag or crate
  layout the node build used is not known.
- Unknown: the node crate that instantiates Context and the real database types.

## Files

harness/ (Cargo.toml, Cargo.lock, sg.sh, src/main.rs, up/), rebuild_match.py (shared comparator, copied from
RE-012-i3921-spot-event-record-2f145c0), verify.py, control_no_share_generics.py, records.json, bodies.bin,
offline.log, MANIFEST.sha256. Rebuilding needs the offline Cargo cache with revm-context 41.0.0 and its locked
dependencies; the recorded check (verify.py --self-test) needs only the repository.
