# RE-005 action-wire · Shared USD send and withdrawal writer

Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
against base 053892b4386addebffa9fdd7dd5755eede988c23.
Independent MIT implementation in src/node115-signed-action-four-field/src/string_record.rs.

## Reproduce from repository root

```sh
d=research/work-items/RE-005-node115-delayed-action-wire
w=$d/usd-send-withdraw
python3 "$w/replay.py" | diff - "$w/offline.log"
python3 "$d/string-record-bodies/check_strings.py" | diff - "$d/string-record-bodies/offline.log"
for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done
(cd "$w" && sha256sum -c MANIFEST.sha256)
```

Only reconstructed code runs. Versions in offline.log. The adjacent
wei-record-dispatch/check.py reads the ELF, decodes the table arms and
builds string-record-bodies/probe.rs via rustc --edition=2021 -O.
tests.log records source, lockfile and input hashes at this increment.

## Evidence and comparison

Change types: non-ui

Proof of change: Both action words previously returned None. At ELF VA
0x2bcbbf0 the dispatcher subtracts 0x86. Table 0x6095dc slots 40 and
48 select action words 0xae and 0xb6 respectively. The arms at 0x2bccbcf
and 0x2bcc8aa supply type and distinct names usdSend (7) and withdraw3 (9)
and advance the record by eight. offline.log preserves both arms and all
instructions in the shared FDE [0x2412830,0x2412c26). Code offsets
are VA minus 4096, data offsets equal VA for these literals.

Observed map/array header 86/96 hex, ID limbs at body +48..+79, chain
at +88. Calls at 0x2412a43 and 0x2412a7e consume destination and amount
(pointer/length +8/+16 and +32/+40), followed by time +80 via 0x25e9f10.
The Rust adapter requires 97 accessible bytes, bounds both spans separately
and uses their lengths independently of capacity.

Runtime logs: offline.log compares complete prefixed Rust bytes with the
RE-015 static model using ELF names. For each arm 336/336 successful cases
and 336/336 descriptor swaps agree, including one unchanged swap. Replacing
only tag and name with the original synthetic strings recovers 13/13
retained successful RE-015 sample hashes and lengths per arm. Each aggregate
frames canonical results with little endian u64 lengths. All 672/672
oversized span mutations per arm were rejected.

Test results: 11 baseline tests, 12 passing in both profiles after the change.
Earlier string replay remains identical. No new dependencies.

## Limits

This is a successful-write model. Rejecting short, overflowing or unavailable
snapshots is an adapter policy. Native error propagation, allocation,
signing and other variants remain open. No compiled comparison, normalization,
registration or gate requested. Next resolve spotSend and its time helper.
