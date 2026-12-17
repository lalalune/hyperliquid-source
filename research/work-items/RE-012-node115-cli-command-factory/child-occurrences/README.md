# RE-012 #3927 — callback versus occurrence rejection on one child key

Node-runtime Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ca5f3dba0007f3e92b14c4e6163c70250a3f8d69. Independent MIT changes
in src/hl-node/src/cli.rs and tests/child_switches.rs.

## Reproduce

Root, Python 3.12.3 and Rust/Cargo 1.95.0 with default locked debug
settings. Only child-switches/probe.rs runs against reconstructed Rust.
No invocation of the captured ELF or of parsed operations.

    p=research/work-items/RE-012-node115-cli-command-factory/child-occurrences
    python3 -B "$p/dispatch.py" | diff - "$p/dispatch.log"
    for t in src/hl-node/target /tmp/node2; do
        cargo build --locked --offline --manifest-path src/hl-node/Cargo.toml --target-dir "$t"
        python3 -B "$p/check.py" "$t" | diff - "$p/offline.log"
    done
    cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml --test child_switches --test cli_and_workspace --test writer_switch_suffix --test address_options
    make verify catalogue-check

## Evidence

Change types: non-ui

Proof of change: staking-deposit --wei=bad --wei=2 previously admitted
the second value on Testnet. The CLI now retains previous occurrences
and reports the bad digit. Two valid values produce a repetition error.

- Both long paths call through RELATIVE slots. The option at linked VA
  0x1631c90 reaches 0x163a070 and the flag at 0x1631e47 reaches
  0x162cee0. Both use 0x1667540. An equal key at 0x1667615 reaches
  the checked increment of the trailing qword at bucket end minus 8.
- The call at 0x16343d1 resolves to FDE 0x164df60..0x1653a7f.
  From 0x164ffcf the control mask, lowest set bit and negative stride
  of 72 select occupied buckets. Keys at -72/-64 are matched against
  0x1e8 option and 0xf0 flag records. This gives no fixed ordering
  between unrelated invalid keys.
- For an option, 0x16510cd reads the vector at -24/-16 and forms
  the end using a stride of 24. 0x1651150 loads the table from +0xb8.
  The owned callback at 0x1651585 uses slot +40. dispatch.log joins
  that offset with all 20 parent factory bindings and checks that
  +24 would resolve differently. Non-success reaches 0x1652c1a
  and exits via 0x1651730. Success advances at 0x1651604, looping
  to 0x165117f. See scalar-diagnostics for numeric error literals.
- 0x1651a06 and 0x1650848 compare the count to two, then test
  mask 2 at +0x1a0 or +0xa8. All 24 registration words lack this
  bit. Both fall through to calls to 0x1674f30, which references
  the duplicate message at 0x43386c and writes tag 13. Changing
  the bit or increasing the threshold reverses the count-two result.

Runtime logs: before.log (same replay against base, assertion expected),
offline.log, dispatch.log and tests.log. The comparison checks projected
presence or rejection for counts 1/2/3 across all 24 declarations plus
four numeric errors. The argument spelling and surrounding CLI error
text are local regression checks. No emulation of allocation, hash
initialization, complete clap rendering or helper closure.

Test results: 50/76 mismatches before, 0/76 on each build. 13 focused
tests passed. Separate make verify and make catalogue-check passed on
the synchronized base. No native byte claim, masking, registration or gate.
Excludes root and run options, precedence across keys and count overflow.
Next trace the common run declarations through the same occurrence
checks, including canonicalization of the hidden RPC alias.
