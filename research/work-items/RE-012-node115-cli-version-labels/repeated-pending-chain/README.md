# RE-001 #3906 | A second --chain while the first awaits a value

Node-runtime, Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test revision `84df54db84cd29504328f349028dc75f4edbc476`, identical src tree
at `8a215b1ce68d48fab5699f76ff098633ff95f672`. Independent MIT changes to
src/hl-node/src/cli.rs and src/hl-node/tests/root_chain.rs.

## Evidence

Change types: non-ui

Proof of change: `--chain --chain Testnet run-validator` gave an unknown
command Testnet. Now the parser reports a duplicate. With `--chain=bad`
as the second token it validates only "bad". Child version still wins.

Runtime logs: target.log contains selected linked ELF VAs, original bytes,
enclosing FDE ranges and relocation slots. before.log and after.log include
source hashes and raw output from the first test executable onward.

### Observations

* The [previous scan](../pending-chain/README.md) establishes root settings,
  tag 1 and the double dash classifier. At 0x1631258 tag 1 bypasses the
  command probe. A long token passes 0x1631290 to 0x16317ed. The name
  before '=' matches the option at 0x1631bf5. Both spellings reach
  0x163a070. Bare input takes 0x163a116 directly to occurrence recording.
  A suffix, even empty, visits 0x162fc50 first at 0x163a1fa. Separate
  ordinary text instead reaches that helper at 0x1631720.
* 0x163a239 calls 0x1667540 with the internal name. An absent key starts
  with one at 0x166766c. Equal length and bytes lead to 0x166772c,
  incrementing the same bucket's final qword. Bare returns tag 1 at
  0x163a37a, attached returns 6 at 0x163a32e with mask 2 clear.
* Check for a reset before validation. The sentinel at 0x564d988 is
  +0x138 relative to rsp+0x60. The copy at 0x166b5a1 moves +0x108
  to +0xf8, putting it at option +0x128. The helper at 0x16683e0
  calls option table 0x6405b40 slot +40. At 0x163b9a2 subtracting
  MIN64 from zero sets overflow, returning null. With setting 1
  (bit 40 of 0x1020780) clear, 0x166888f falls through to return.
* The [root validator](../../RE-012-node115-cli-command-factory/root-chain/README.md)
  visits values at -24/-16 before occurrences at -8. Callback +40
  resolves to 0x564df90. Failure leaves at 0x165159a. Count two and
  flags 0x425 reach 0x1674f30. Count one or toggling bit 1 avoids it.

### Inference

Remember the interrupted occurrence separately until child and chain
validation succeed. A second bare token at EOF retains the existing
[missing command](../../RE-012-node115-cli-empty-help/README.md) result
via 0x1632f8d. Single bare EOF retains its local missing-value convention.

## Reproduce

Repository root, Python 3.12.3, GNU binutils 2.42, make index and fde-index
outputs, Cargo/rustc +stable 1.97.1, default debug profile.

    p=research/work-items/RE-012-node115-cli-version-labels/repeated-pending-chain
    python3 -B "$p/../pending-chain/replay.py" | diff - "$p/../pending-chain/target.log"
    python3 -B "$p/replay.py" | diff - "$p/target.log"
    python3 -B "$p/../verify.py"

The direct command in locked.log failed before compilation (checkout
prefix removed). The hl-node lock lacks the chrono and const-hex edges
from 11a5cc8550964db482b3ddc3a35cfbdf456a38a2. In ignored work only,
reuse the serializer's three lock records and its vendored cpufeatures
patch. No tracked build changes. For before, apply only the test diff to
the test revision. For after, copy the patched cli.rs into the staged
hl-node/src directory. Use the same command for both.

```sh
mkdir -p work/3906/src
for path in src/*; do
    if [ "$path" != src/hl-node ]; then ln -s "$PWD/$path" work/3906/src/; fi
done
cp -r src/hl-node work/3906/src/
python3 - <<'PY'
from pathlib import Path
lock = Path('work/3906/src/hl-node/Cargo.lock')
marker = '[[package]]\n'
header, *records = lock.read_text().split(marker)
def key(row):
    return row.splitlines()[0]
by_name = {key(row): row for row in records}
for row in Path('src/node115-alt-trading-action-serialize/Cargo.lock').read_text().split(marker)[1:]:
    if key(row) in ['name = "const-hex"', 'name = "cpufeatures"', 'name = "node115-alt-trading-action-serialize"']:
        by_name[key(row)] = row
lock.write_text(header + ''.join(marker + by_name[name] for name in sorted(by_name)))
PY
cargo +stable test --locked --offline --manifest-path work/3906/src/hl-node/Cargo.toml --target-dir work/3906/target --config "patch.crates-io.cpufeatures.path='$PWD/src/node115-db/vendor/cpufeatures-0.3.1'" --test root_chain --test root_chain_scope --test pending_child --test pending_run_values --test writer_switch_suffix --test child_switches --test command_help --test command_version -- --test-threads=1
```

Test results: 19 passed and three failed before Cargo stopped. All 26
passed after. An intermediate test edit failed E0277 on &&str, corrected
with copied(). Parent verifier passed two corruption controls. Only Rust
reconstruction tests ran, including reconstructed help and version commands.
No captured execution, byte comparison, masking, helper closure or gate
claim. The secondary runtime parser is unchanged. Unknown root flags,
terminators and exact diagnostics remain open. Next trace a pending chain
followed by an unregistered long name.
