# RE-001 #3906 | When does the production client sample age?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [startup packet](../README.md) ends at the client adapter.
The [age packet](../../RE-001-node115-fod-modification-age/README.md)
leaves its consumer open. This change reconstructs one decision between them
in `src/node115-base/src/production.rs`. No captured execution.

## Observations

[Selected bytes, relocations and unwind ranges](target.txt) use ELF VAs.
The thread call at `0x15b8d05` resolves to `0x155f8d0`. Calls at
`0x155f957` and `0x155f99f` select the builder and monitor. The builder
stores table `0x63fe5b8` at +0x60 and zeroes +0x78 and +0xa9.
At `0x1566881` slot +0x28 resolves to `0x1565360`. Its single 40-byte
entry has tag zero. The first 16 bytes at `0x4677e1` and eight immediate
bytes written at offset 15 give `/tmp/zip_and_upload_ren`. The +0x20 word
`0x409c200000000000` is 1800.0. The monitor loads it at `0x156691f`.

With +0xa9 clear, `0x1566d1e..0x1566d5c` increments the +0x78 word,
substitutes all ones on wrap, caps at three unsigned and multiplies.
All three possible products are positive normal doubles unchanged by
the following floating-point checks. At `0x1566dcd` a threshold above
the supplied elapsed value skips the read. Equality reaches
`0x1566de0 -> [0x64e1250] -> 0x1567c10`. Tag zero selects the direct
age call through `0x64e0a50`.

| Result | Branch | Argument to 0x1565460 on normal continuation |
| --- | --- | --- |
| Error tag 1 | 0x1566dee to 0x1566f29 | 2 at 0x1566fad |
| Age strictly above threshold | 0x1566e03 to 0x1566fc0 | 1 at 0x156703c |
| Equal, lower or unordered | Fall through to 0x1566e09 | No call for this entry |

## Inference and limits

The Rust names describe the observed branches. The callback supplies an
age in seconds and the return value represents only the restart decision.
The caller supplies the already computed elapsed value and counter.
No file read, process operation, logging, clock conversion or counter update
is implemented here. The nonzero +0xa9 path bypasses scaling and is outside
this builder. NaN and maximum count are defensive inputs with no claim
of reachability. Next trace the outer eligibility checks before the table
call. No compiled byte comparison, masks, whole-function claim or gate change.

## Evidence

Change types: non-ui

Test results: Base `19d93f1ca2fb16f379b7fd6968df39c7ca511a6a` and this patch.
The crate and parent packet were unchanged since the negative replay at
`660640e041390385a976cbc3bcafabc2d3205036` and the first run at
`d1eb4132aa2932ed5302d36344ac012b2c56def7`. Linux x86-64, GNU binutils 2.42,
cargo 1.97.1 (c980f4866), rustc 1.97.1 (8bab26f4f), LLVM 22.1.6.
The supplied doctor, verify and index logs reported static readiness, verified
inputs and unwind indexes. Exact rebuild remains open.

Proof of change: The same integration test on the base with only the test
added [fails to import the API](before.log), exit 101. Changing only
`seconds > threshold` to `seconds >= threshold` in the new match guard
[incorrectly selects Stale](mutant.log), exit 101. Restoring strict comparison
passes both tests and the existing startup test. The synthetic callback
checks the path and panics if invoked early.

Runtime logs: [Offline results](after.log). Logs retain the diagnostic or
test section, omitting build chatter and vendored anyhow and chrono warnings.
Run from the repository root with the generated FDE index. The static block
reproduces target.txt after trimming trailing spaces.

```bash
set -euo pipefail
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
grep -E '^0x(15b8cd0|155f8d0|1564b30|1565360|1565f40|1567c10|1565460|1505b70)\s' work/index/node-115-fde.tsv
readelf -rW "$b" | grep -E '000000000(63fe5e0|64e1168|64e1170|64e1178|64e1250|64e0a50) '
objdump -s --start-address=0x4677e1 --stop-address=0x4677f8 "$b"
objdump -wd -Mintel --start-address=0x155f8d0 --stop-address=0x1568217 "$b" |
  grep -E '^ (155f(957|99f)|156(508b|5092|50ce|50d6|5395|539c|539f|53a9|53ad|53c8|53d2|5405|6875|6881|68e4|691f|6926|6b53|6ce5|6cee|6cf6|6cfe|6d(10|18|1e|22|25|28|2f|33|37|3b|40|47|4c|52|56|c7|cd|d1|e0|e6|ee|f4|fd)|6e03|6f29|6f3e|6f91|6fa8|6fad|6fc0|6fcd|7020|7037|703c|71e3|7226|7c21|7c24|7ebc)):'
objdump -wd -Mintel --start-address=0x15b8cd0 --stop-address=0x15b8d0b "$b" | grep '15b8d05:'
```

```bash
export CARGO_TARGET_DIR="$PWD/work/client-age-target"
cargo +stable test --offline --locked --manifest-path src/node115-base/Cargo.toml --test production_client_age
cargo +stable test --locked --offline --manifest-path src/node115-base/Cargo.toml --lib production::tests
rustfmt +stable --edition 2024 --check src/node115-base/src/production.rs src/node115-base/tests/production_client_age.rs
```
