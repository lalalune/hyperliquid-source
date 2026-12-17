# RE-012 #3911 | Where does a pending connector resume?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source b7f1b4c0b4e93071cbe4404fdf5d8b0553a28191. Static ELF virtual addresses.

## Evidence

- Change types: non-ui
- Test results: Two current locked Rust 1.95.0 builds reproduced the original connector object body and all 74 text relocation records. Python 3.12.3 and Capstone 5.0.7 verified one full STT_FUNC against the FDE [0x5ab3b90,0x5ab4386). No captured execution.
- Proof of change: [Original bindings](../../RE-012-node115-tcp-client/records.json) covered four entries per switch. The rebuilt 68-byte section has 17 PC32 relocations. The table starts from the four text addends imply widths 4,5,4,4. All 17 destinations are instruction starts and all 68 bytes match [0x939fe8,0x93a02c).
- Runtime logs: [Offline replay](offline.log), [raw target, trials and relocation values](results.json), [placed code](placed.hex).

The call at 0x5ab3fd5 goes through 0x64e14d8 to 0x5cf22f0.
Result tag 3 jumps to 0x5ab4232. The store at 0x5ab4240 writes 4
through the saved pointer to +0x60. On reentry state 3 of the outer
poll selects 0x5ab3bf6. State 4 at +0x60 uses the previously unchecked
word at 0x93a008, signed relative to 0x939ff8, reaching 0x5ab3cea.
States 3 at +0xc0 and +0xbc select 0x5ab3d08 and 0x5ab3d38,
returning to readiness without opening another socket. Pending and
readiness are interpretations from the Rust poll and its bindings.

## Reproduce

From repository root with cached locked crates and two fresh build directories.
The current client works directly. An exploratory old client substitution
failed with E0599 because typed.rs now needs read_response_with.
The initial missing parking_lot cache was filled by locked Cargo fetch.

```bash
t=research/work-items/RE-012-node115-tcp-client
p=research/work-items/RE-012-node115-client-deadlines/connector-resume
for d in work/i3911obj work/i3911second; do
  CARGO_BUILD_JOBS=3 RUSTFLAGS=-Csave-temps cargo +1.95.0 build --manifest-path "$t/Cargo.toml" --target-dir "$d" --release --offline --locked
done
python3 -B "$p/replay.py" work/i3911obj work/i3911second > "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Comparison and limits

The existing tcp-client probe builds src/net-utils under ThinLTO.
Use the earlier binding map as a fixed layout assumption, including
target panic coordinates. Recheck external slots, imports and FDEs.
Apply S+A-P for each field with the corresponding symbol, GOT slot or PLT
address. Table entries use the fresh object's text symbol and addend,
including the 362 addend at byte 32. No masks. Raw 1790/2038 becomes
2038/2038 placed, unique among seven same-size text FDEs. Each field
perturbation, each single-byte low-bit mutation and each table word
mutation failed equality, including substituting state 3 for 4.
Upgrade node115-fp-tcp-client-5ab3b90 in place using placed.hex at offset
zero. Keep table bytes separate. Linked layout is conditional on the
external bindings. Helper bodies, unwind metadata and outer client
extent remain open. No gate change. Next check the callees from this build.
