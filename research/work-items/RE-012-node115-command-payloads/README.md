# RE-012 | Which fields does each selected command own?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` plus the local worktree.
This packet covers the runtime and front-end CLI parsers, cli_payloads,
cli_results, runtime_integration and cli_and_workspace. The #115
[extractor map](../RE-012-cli-config-115/CONTRACT.md) left the signer and
validator helper opaque. The runtime grouped several unrelated options into
one command. This check follows the actual helper, the integer conversion
paths and the output stores to recover the active payloads.

## Observations

[Replay](commands.py) interprets the x86 instructions from 0x5654bf0. The
19 signed offsets at 0x928884 route the name length to a comparison path.
A null child for any of the fourteen names, 64 unsupported test strings
and all 1,992 one-bit name mutations give tag 16 before any lookup. The
[records](records.json) preserve the table, exact FDE hashes, relocation
slots, distinct PCs visited, ordered option probes and source locations.
Addresses are virtual addresses before load bias.

| Tag | Active data |
| --- | --- |
| 0 or 1 | Validator profile with absent or present commission |
| 2 or 3 | Non-validator or validator, both call 0x564d390 |
| 4 | Translation input and output |
| 5 | Owned action text only |
| 6 | Delegation amount at +8, address at +16, undelegate at +36 |
| 7 or 8 | Deposit or withdrawal amount at +8 |
| 9 or 15 | Print address or approve non-expiring agent, no other fields |
| 10 or 11 | Alert message or reachability state path |
| 12 or 13 | State and output paths, two presence bytes only for L4 snapshots |

* The profile reads the required state path first. The remaining probes
  visit node IP, name, description, unjailed, disable-delegations, commission
  and signer in that order. Stores at 0x565599f..0x5655a14 separate empty
  owned strings from absent ones and distinguish false, true and absent by
  bytes 0, 1 and 2. Only the presence of commission selects tag 1.
* Both 0x5654c6e and 0x5655969 call 0x150d640 through 0x64e0b88. The
  optional prefix comparison uses 0x7830. Bytes preceding the 40-byte
  suffix must represent ASCII zeroes. The iterator via 0x64e0b90 produces
  twenty bytes, then must be exhausted. The probes vary every printable
  ASCII character as padding, as a high digit and as a low digit in each
  caller. Odd widths, uppercase prefix, excess nonzero padding, UTF-8
  splits, whitespace and wrong digits exercise rejection. This validates
  reuse of node115-base's address_text reader at these two sites.
* Commission, delegation and deposit parse unsigned decimal inline.
  Withdrawal calls 0x5655de0. All four accept a single leading plus,
  leading zeroes and the inclusive u64 maximum. The replay keeps failure
  code 0 for empty, 1 for malformed and 2 for overflow, including an
  overflow that precedes a later malformed byte. Mutation controls change
  13 immediate tag stores, the commission selector, all four plus tests,
  Boolean comparison, prefix comparison and padding comparison. Each
  changes the result. Only the in-memory instruction reader is patched.

## Comparison and limits

[Vectors](payloads.jsonl) give argument suffixes and active data for 249
successes and the first missing or invalid key for 136 failures. The
[Rust test](../../../src/node-runtime/tests/cli_payloads.rs) compares these
fields for all 385 rows, including the 128 subsets of optional profile
inputs. Error cases compare the failing option, without reproducing native
panic formatting or the diagnostic byte in Rust. The application tests
cover address acceptance separately. The application retains its argument
map and performs its existing run-configuration conflict check downstream.
The runtime now rejects unused options. Alias and default injection rely
on the [common declarations](../RE-012-node115-cli-common-settings/README.md).
Missing style in a pre-parsed map is tested directly in the interpreter.
Normal argv processing supplies the default.

Value and presence queries at 0x4e4ca30 and 0x4e4c8e0 use synthetic parsed
matches. The allocation hook checks size and ownership. Copy, construction
and drop of opaque diagnostic objects, and the missing/invalid panic sinks
are boundaries. The target parser's full tokenization, duplicate handling,
help, allocation failure, unwinding, inactive bytes, physical enum layout
and subsequent execution remain outside this comparison. No node was run,
no key used and no command submitted. No new matched window or gate follows
from these behavioral checks.

## Reproduction

From the repository root with pinned offline dependencies, run the following.
Use separate target directories. Both release code objects and each pair of
linked test executables agree. Rust archive metadata differs. The
[validation log](validation.txt) records checks, failures in other packets,
source hashes and tool versions.

```sh
p=research/work-items/RE-012-node115-command-payloads
d=work/runtime-gossip-115
python3 -B "$p/verify.py"
export CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_LTO=thin
for n in 112 113; do
  CARGO_TARGET_DIR="$PWD/$d/build$n" cargo +1.95.0 build --offline --locked \
    --manifest-path src/node-runtime/Cargo.toml --lib --release
done
bash "$p/link.sh" "$d"
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test cli_and_workspace
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
