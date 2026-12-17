# RE-012 #3927 — render signer address failures through the reader diagnostics

Node-runtime, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base cea369cfc73fa307633b20a4fd1e6e47f49b209f. Independent MIT Rust in
src/hl-node/src/cli.rs and tests/address_options.rs.

## Reproduce

From root, Python 3.12.3, rustc/cargo 1.95.0, locked debug builds.
Only reconstructed parse_args runs. Target is read as ELF data.

    p=research/work-items/RE-012-node115-cli-command-factory/signer-reason
    for t in src/hl-node/target /tmp/node2; do
        cargo build --locked --offline --manifest-path src/hl-node/Cargo.toml --target-dir "$t"
        python3 "$p/check.py" "$t" | diff - "$p/offline.log"
    done
    cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml --test cli_and_workspace --test address_options
    make verify catalogue-check

## Evidence

Change types: non-ui

Runtime logs: before.log and offline.log include fixture and output SHA-256,
raw VA slices and FDE bounds. Run the same probe on the prior build to
reproduce before.log (expected failure). Compare the reason inside the
local error envelope, plus successful spelling retention. Both option
forms. See sibling address-cli for bindings and reader acceptance proof.
No native execution, byte equivalence, masks, registration or gate.

Proof of change: 0x5654ac2 keeps the error object. The call at
0x5654b09 reaches 0x1456ae0 with default flags 0x60000020 so the
alternate chain at 0x1456b59 is skipped. The getter at table +8 returns
payload +56 and a second table. 0x1455e50 dispatches through that
table +32. The replay follows three pairs of RELATIVE relocations
and checks that substituting slot +24 breaks each resolution.

- 0x150d679 checks the length after prefix removal. 0x150d690 sends
  a split inside a UTF-8 character directly to 0x150d846 (15 bytes),
  ahead of padding validation at 0x150d6a6. Short and padding arms
  use tagged lengths 61 and 97, interpreted as 30 and 48 bytes via
  the compact format arguments passed to 0x14ce760.
- 0x150d73c handles another lowercase prefix in the final 40 bytes.
  The iterator index starts at zero after that step. Mask 0x100002600
  skips tab, LF, CR and space. Error stores at 0x5c4de21 preserve
  the character and byte index. All prior consumed characters are ASCII.
  Premature exhaustion at 0x150d83c synthesizes tag one.
- Getter 0x14cb5c0 selects 0x63f96f0 whose Display method 0x5c4da30
  uses the 20-byte length message for nonzero tags and the template
  at 0x446157 for tag zero. The two other Display methods forward
  borrowed and owned string slices.

Test results: both builds matched 2538/2538 modeled outcomes, down
from 2534 mismatches. Nine tests and checks above passed. The shared
probe and ELF helpers live in ../validator-reason. That replay still
matches all 414 cases. The signer test includes CR/LF outside the
line-based corpus. Cases are inferred from static branches and data,
without emulating allocation, generic formatting helpers or clap.
No claim for alternate formatting, writer failures or outer text.
Next investigate ordering when two CLI callbacks reject the same command.
