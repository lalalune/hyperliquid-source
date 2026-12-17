# RE-012 · NV broadcast rejection and owner cleanup

Issue #3927, `node-runtime`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The analysis uses linked VAs in `artifacts/node/115/hl-node`.
Base `fb902e17b6a05d0b0f6a9669987d044804705360`. The previously
unregistered FDEs are `0x5a52890..0x5a5291e` and `0x5a81590..0x5a8164b`.

## Evidence

Change types: non-ui

Proof of change: The [NV channel study](../RE-012-node115-gossip-nv-channel/)
identifies a rejected send returning to `0x5a80fe1`. Its error constructor
at `0x5a81590` references the 28 bytes at `0x93b8fe`
(`client block receiver closed`). If constructing that error unwinds,
the call at `0x5a81638` drops the rejected value. The verifier checks the
literal reference, this call and all four equivalent Arc releases in
the constructor itself.

The cleanup function takes two words. A null first word selects the plain
payload in the second word. Otherwise the first word owns the body and
a non-null second word owns a vector of rows. Each strong count is
decremented atomically and only its last owner takes the slow path.
The LSDA in both ELFs covers offsets [21,30) and lands at +103 to drop
the optional rows if dropping the body unwinds. The second word cannot
be treated as a plain byte vector in this landing pad.

| Displacement offset | Operation | Target slot or PLT | Destination |
| --- | --- | --- | --- |
| 26 | body release | 0x64e4f98 | 0x5a8d7c0 |
| 61, 130 | row release | 0x64e4fa0 | 0x5a8b3e0 |
| 91 | plain bytes | 0x64e4cb8 | 0x5a8e7c0 |
| 138 | resume | 0x63f0a50 | _Unwind_Resume |

The first [linked Rust symbol](bodies.bin) has 127 raw-equal bytes and
122/122 matching bytes outside the five four-byte displacements.
[records.json](records.json) retains all differences and destinations.
The four GOTPCREL fields are bound via RELATIVE entries in both images.
PLT32 resolves via the import jump slot. [verify.py](verify.py) also
recompares the three already registered Arc slow paths over their full
160, 155 and 57 bytes and checks the next call edges. No helper is credited again.

The second Rust body reconstructs the error constructor. It matches
155/187 raw bytes and 147/147 bytes outside ten displacements. The PC32
LEA must reference precisely the same 28-byte message in each ELF. Its
PLT32 call at +19 reaches the 51-byte anyhow::Error::msg specialization,
identified by the pre-existing transport symbol witness
`RE-012-node115-tcp-client/records.json` row 7. The call at +168
reaches the first function. The other fields cover the four Arc releases
above, two resume imports and panic_in_cleanup. The constructor's code
and the two unwind paths are checked against the actual destination
of each field. No lower-partition function was reconstructed.

Test results: Run at repository root on x86-64 Linux, Python 3.12,
pyelftools 0.33, rustc 1.95.0. The flags and pinned local dependencies
are in [Cargo.toml](model/Cargo.toml). The operand reader comes from
the [writer cleanup packet](../RE-012-node115-runtime-high-writer-cleanup/).

```sh
p=research/work-items/RE-012-node115-runtime-high-nv-reject
python3 "$p/verify.py"
CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$PWD/work/nv-test" cargo +1.95.0 test --offline --locked --manifest-path "$p/model/Cargo.toml"
python3 -m unittest tests.test_node_runtime_high_nv_reject_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) records two clean builds,
the same-length wrong-literal control, 658 one-bit changes, 15 relocation-kind
substitutions and the layout test. Neither captured binary ran.

## Inferences and limits

[The ownership model](model/src/lib.rs) adapts this repository's MIT
[consensus layout](../RE-008-node115-consensus-identity-batch-15/source/messages.rs)
with an optional row owner. With three codegen units, a standalone
destructor probe yielded a 150-byte row drop. Including the error constructor
with the anyhow macro reproduced all three helpers without a pinning marker.
The original type names and crate partition are unknown. The wrong-literal
feature uppercases the last word of the message. Its constructor still passes
the masked comparison and fails the literal check. The nested parent and
certificate drops have different extents and remain uncredited. The next
comparison is the producer's propagation of the rejected pair at
`0x5a80fe1`. No gate change.
