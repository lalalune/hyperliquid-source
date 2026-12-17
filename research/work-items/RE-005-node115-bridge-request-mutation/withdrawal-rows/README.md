# RE-005 #3917 bridge withdrawal outer removals

Previously both pre-insertion callbacks were opaque. WithdrawalRows now
models a flat removal for either collection, including the caller's tag
test. Two tests cover every position, length and head through capacity
nine plus malformed fixtures and differing sentinel widths.

## Observations

The withdrawal-return packet grounds the shared key. At 0x44d7e54 and
0x44d7ea4 the +128 and +184 wrappers add 24 to RSI before calling
0x3ce4f30 and 0x3ce8580. The flat path excludes the signed minimum
(overflow subtracting it from zero in the first case). Search returns
one for absence, otherwise RDX indexes the ring. The address comparison
uses 20 bytes at +8 followed by unsigned qword ordering. On an in-range
hit the wrapped slot index scales by 104. The last 72 bytes are saved.
At 0x3ce512b and 0x3ce8793 suffix length >= index selects the prefix,
advancing head modulo capacity. Both paths decrement length after moving.
Miss writes a qword of 2 or 2^63+1 respectively. At 0x3689ff0 the
first wrapper tests only the low dword for 2. At 0x36898e0 the second
tests the full qword for 2^63+1. Even a synthetic hit carrying that
sentinel is removed before the wrapper reports absence.

## Comparison and limits

Complete target search FDEs 0x455a430 and 0x4557cc0 differ at 10/739
bytes. Move FDEs 0x45789c0 and 0x457a650 differ at 18/566. Both pairs
agree throughout after replacing only RIP disp32 with the checked GOT
VA (five memcmp and nine memmove references per respective body).
The log retains all originals and offsets. Thirty bit flips rejected.
Other ranges are selected blocks. Logical moves assume valid storage
and overlap-preserving transfers. Fixture checks are local. Tree paths,
native padding, ownership and nested value selection remain open.
Next trace the two nested lookup keys in the returned images.

## Reproduce

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
based on 29c14eeadf8c9e19582e534e1863fc099e173537. From repository root with src/bridge/Cargo.lock

~~~sh
python3 research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-rows/replay.py
cargo test --locked --offline --manifest-path src/bridge/Cargo.toml -- --test-threads=1
cargo test --locked --offline --manifest-path src/bridge/Cargo.toml --release -- --test-threads=1
(cd research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-rows && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Test results: Both profiles passed. See offline.log for versions, ELF VAs (.text file offset VA minus 4096), FDEs, Capstone x86-64 bytes and negative controls.
- Runtime logs: offline.log contains static checks and offline Rust tests only.
- Proof of change: src/bridge/src/state.rs and src/bridge/tests/withdrawal_rows.rs implement and exercise the bounded behavior above. No captured execution, compiled Rust identity, window registration or gate claim.
