# RE-005 #3912 action-wire validator profile decimal length

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 222005b74705fb0168d685e548a49d5494a5edfb. Independent MIT Rust
src/node115-signed-action-four-field/src/delayed.rs tested at
82d2614e37455555f15c0ee8358fecc40d6934e9dfc9dba72e80bf5ab7dd77b6.

## Evidence

Change types: non-ui

Proof of change: offline.log records ELF VAs and complete FDE disassembly
for the profile writer and numeric callbacks. Text file offset is VA minus
4096. The call at 0x220b6db reaches 0x2699d20. The load at 0x2699d61
resolves through 0x64e61c0 to [0x44e61c0,0x44e61f3), which loads
0x64e0a98 at 0x44e61c9 for a nested formatting argument. That second
slot resolves to [0x1689420,0x168952a). At 1000 the formatter starts
extracting groups of four decimal digits. The indexed two-byte reads
use the 00 through 99 table at 0x46ea12. The store at 0x168949c
combines the two pairs. The inferred unsigned decimal field contributes
1 through 20 bytes to the 86 fixed bytes. Rust already implements this
behavior. New regression checks cover str8 length and decimal prefixes.

Runtime logs: offline.log records the prior decoder failure at 0x1689495.
Only this replay interprets the exact pinsrw there, replacing lane one of
xmm0 from [rdi+2*r11]. A changed lane is rejected. No verifier changes.
Synthetic 11-key leaf, tags 0xa4 and 0xb4, flags 0 and 31. Static
interpretation of the writer and both delayed paths with scalar hex
feature selection. Inner bytes and delayed hashes retained. No node run.

Test results: 8/8 Rust outputs match including 999, 1000, 10000, the
second group threshold and u64::MAX. 52/52 malformed adapter controls
rejected including shortened records, altered tags, bad extent and links
to out-of-range roots. tests.log has 79 tests per profile, paths redacted.
Base make verify failed on unrelated tools/gas_auction_price.py pin.

## Reproduce

From repository root with versions in offline.log, existing Cargo.lock,
sibling validator-profile-leaves and account-vault-records probe
(rustc --edition=2021 -O).

    p=research/work-items/RE-005-node115-delayed-action-wire/validator-profile-decimal
    python3 "$p/compare.py" >work/decimal.log
    cmp "$p/offline.log" work/decimal.log
    s=src/node115-signed-action-four-field
    cargo test --locked --offline --manifest-path "$s/Cargo.toml"
    cargo test --release --locked --offline --manifest-path "$s/Cargo.toml"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

No masks, compiled identity, full helper/data closure, native error
semantics, registration or gate claimed. Next test multilevel ascent.
