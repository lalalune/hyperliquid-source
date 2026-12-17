# RE-009 #3910 storage • exact checkpoint lookup and scan failure lifetime

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4e1439d53dbf8682ad7c3b697f5f98f8b92f3a03. Static ELF VAs.

## Evidence

Change types: non-ui

Proof of change: DbHome::find_checkpoint_at used the standalone lookup
without consulting OwnedDbDir's shared build mode. It now calls the new
db_home/exact.rs selector with that initializer and the real scan_message.
The first load at 0x4468c34 precedes the call at 0x4468c51 to 0x4468e30.
Only signed overflow on negation of the result word reaches the second
load at 0x4468c68. Both use 0x64f01d8. The error drop dispatch at
0x4468c7c follows it. Success scales the length by 32 and compares the
height at row+24 at 0x4468cca. Duplicate matches return the first row.
The test records initialization, scan, recheck and drop in order.

The prior rejected-references build reported 354 bytes for standalone
lookup. The parent scan.rs matched 518 with its own tuple selector.
Here the production generic selector instantiated with actual Candidate
rows, a LazyLock using the database mode parser and an anyhow 1.0.86
adapter around scan_message matches the complete 518-byte FDE at
0x4468c20..0x4468e26. The database itself retains String errors and its
out-of-line shared initializer. Its monomorphization and the standalone
function are **not** claimed byte matches. No production dependency added.

Test results: both ThinLTO builds agree, 448/518 raw and 446/446 outside
18 four-byte PC32, PLT32 and GOTPCREL operands. The replay checks all
destinations and addends, rejects 518 single-byte mutations and truncation,
and verifies all five scan xrefs with the parent decoder. records.json
indexes decoded compiler.hex. Existing first-party registration only.
Runtime logs: offline.log and tests.log. Synthetic directories only.
27 debug and 9 release tests passed. The restore publication verifier
replayed 11 FDEs, 121 instructions, 14 data facts and rejected 823 mutations
before updating its live db_home.rs hash from
a4d9b0a26e3c6054e5615fe627d90ee311c27acfe0b256f18e9eefc67f69eb9c.

## Reproduce

From repository root with the parent's offline dependency cache and
Python Capstone. Only rebuilt Rust runs.

```sh
q=research/work-items/RE-009-node115-checkpoint-scan-errors/exact-mode
w=$(mktemp -d work/exact.XXXXXXXX)
bash "$q/run.sh" "$w" > "$w/log"
cmp "$w/log" "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-009-node115-restore-publication-staging/verify.py
cd src/node115-db
cargo +1.95.0 test --offline --locked --lib --test checkpoint_home --test restore --test restore_publication --test file_publication
cargo +1.95.0 test --offline --locked --release --lib --test checkpoint_home
```

The scan body, error allocation, unwind metadata and transitive Once
dependencies remain open. No gate requested. Next test exhaustion
inside escaped multibyte names through this same lookup.
