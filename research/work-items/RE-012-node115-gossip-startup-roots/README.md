# RE-012 — Which gossip roots does a non-validator load?

Component `node-runtime`, Linux x86-64 node #115,
`artifacts/node/115/hl-node` (105,896,032 bytes), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
Linked virtual addresses below are hexadecimal and ends exclusive. The
captured ELF was read as data. No address was contacted. The new tests
exercise only rebuilt Rust, temporary files and local loopback fixtures.

## Evidence

Change types: non-ui

Test results: [Recorded commands and output](validation.txt) cover two
release builds, the independently linked offline CLI, 36 runtime tests,
18 selected hl-node tests and 13 transport tests. Platform Linux x86-64,
Rust 1.95.0, Python 3.14.10 and GNU objdump 2.47. Inventory reproduction
and generated catalogue check passed. The repository-wide test run is
separate and incomplete. No CI, original node execution or container claim.

Proof of change: the previous startup override helper returned None for all
four missing-file cases. The selector now distinguishes missing required
configuration from one or two built-in roots and from a present, empty vector.
A regular override has priority over the built-ins and an explicit vector
wins before the file check. The [boundary and failure tests](../../../src/node-runtime/tests/gossip_startup.rs)
cover all four arms, duplicate roots, corrupt text, invalid UTF-8, malformed
MessagePack, chain mismatch, a nonregular path and panic text. The
[CLI tests](../../../src/hl-node/tests/gossip_override.rs) check the error before
checkpoint creation and keep dry-run behavior separate from a fatal launch.

Runtime logs: [validation.txt](validation.txt) contains test names and outcomes,
compiler symbol sizes, hash comparisons and the initial unmatched standalone
experiment. [records.json](records.json) retains 13 surrounding FDE hashes,
file offsets, instruction samples, signed branches, data and raw comparison
offsets. The only rebuilt bytes in [rebuilt.hex](rebuilt.hex) are the complete
compiler FUNC selected by its Rust symbol. Toolchain warnings and absolute
checkout prefixes have been omitted from the log.

## Reproduce

Use Bash in the repository root. Pick two empty target directories.
`CARGO_PROFILE_RELEASE_PANIC=unwind` includes the cleanup landing pad
observed in the target. The normal runtime release profile still uses abort.
The optional memory-backed temporary directory in the log reduces disk I/O.

```bash
set -eu
d=work/runtime-gossip-115
p=research/work-items/RE-012-node115-gossip-startup-roots
make doctor
make verify
make reproduce
for n in 5 6; do
  CARGO_TARGET_DIR="$PWD/$d/unwind-build$n" CARGO_PROFILE_RELEASE_PANIC=unwind \
    cargo +1.95.0 rustc --release --offline --locked \
    --manifest-path src/node-runtime/Cargo.toml --lib -- --emit=obj
done
python3 "$p/verify.py" "$d"/unwind-build{5,6}/release/deps/node_runtime-*.o
objdump -d -Mintel --start-address=0x5644fd0 --stop-address=0x5645ffb artifacts/node/115/hl-node
export CARGO_TARGET_DIR="$PWD/$d/target"
cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/net-utils/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --lib --test cli_and_workspace --test gossip_override --test e2e_node_runtime
make catalogue-check
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations and implementation

Both 2af46b4 and 2cbbda8 use slot 64e74d0, RELATIVE addend 5644fd0.
Both test the first byte of the result against 44. Inequality branches to
the owned-error copy, then to 2af6530 or 2cbfc40. The panic Locations at
6448130 and 644e428 independently resolve to `node/src/startup.rs:355:17`.

At 5644feb the root vector's first word goes to a negation, then JNO at
5644ffc. Only the signed minimum takes the file-selection arm. An explicit
vector takes 56453e4, including when the length is zero. Both fixed sources
share the initialization at 5645408. The check at 5645453 reads the length
from +148. The empty path selects the nonempty assertion at 92a75d.

The fallback executes only if 5645036 says the 27-byte relative override
path is not a regular file. At 5645494 a zero-extended chain byte indexes
four signed words at 9287b4, each relative to the table base. The chain
order follows the [#115 chain visitors](../RE-017-node115-replay-restored-chain/)
and [independent chain consumers](../RE-015-node115-sandbox-http-route/).

| Chain byte | Landing | Observed result |
| --- | --- | --- |
| 0 Local | 56454a8 | 40, missing configuration filename |
| 1 Sandbox | 5645b1a | Four bytes from the immediate at 5645b34, length 1 |
| 2 Testnet | 5645b41 | Eight bytes from the immediate at 5645b5b stored at 5645b65, length 2 |
| 3 Mainnet | 56454a8 | 40, missing configuration filename |

The literals are decoded in x86 memory order. A regular file enters
57d25e0. Failure in the file path returns the two owned strings at +8
and +20 with tag 41. The Display function at 564ad60 subtracts 2e and
selects entries 18 and 19 for these tags. The four file-error constructors
supply the operation, expanded path and underlying error. The two resulting
diagnostic templates are at 4450ea and 44bf5f. The same dispatch binds
the gossip RPC message at 4450ac. See the [earlier file grammar](../RE-012-node115-gossip-config-decoder/).

`GossipStartup::resolve` returns a fixed configuration or a reloader with
the observed timestamp. `for_non_validator` implements fatal handling.
The dry-run path deliberately reports a missing required file while
preserving workspace inspection without a running node. A malformed
override still stops dry-run. The validator dry-run retains its override
check. No live validator root policy is inferred. The effective
`n_gossip_peers` fallback and complete native error representation are open.

## Comparison and limits

Two integrated opt-level 3, one-CGU unwind builds each match the complete
73-byte FDE 2af6530..2af6579 outside six four-byte PC-relative operands.
49 bytes are raw equal. Each of the other 24 bytes differs. The verifier
checks the source relocation kind and addend and resolves the target
destination for each field. No opcode, register, branch or padding is masked.

| Offset | Binding | Remaining gap |
| ---: | --- | --- |
| 18 | 64e6e88 to 564ad60, NodeError Display | Source 1327 bytes, target 1177 |
| 30 | 432c30, compact non-validator panic template | Literal equal |
| 37 | 6448130, panic Location | Different file, line and column |
| 48 | 64df6b8 to 1680e80, panic_fmt | No linked helper comparison |
| 61 | 2aaf620, owned-error cleanup | Source 105 bytes, target 213 |
| 69 | 63f0a50, PLT jump | Dynamic symbol resolves to _Unwind_Resume |

All 49 non-relocation changes are rejected. Mutating each of the 24 masked
bytes is detected by destination comparison. Changing any byte of the chain
table fails the branch check. The second native body is 197 bytes and inlines
cleanup. It remains unmatched. The 189-byte isolated probe used the original
runtime error module and did not establish identity. No whole-crate
identity gate is requested. Next, reconstruct the 22-way error ownership
dispatch and its nested cleanup arms in the second caller.

## Record correction

On main b120053efb the verifier stopped at `evidence drift in
records.json`. The records pinned three values of the reconstruction:
the NodeError Display size, 1,327 bytes; the NodeError drop size,
105 bytes; and the source panic Location, src/gossip_config/startup.rs
line 69, column 5. Two builds of b120053efb and two of 4c7628a4f0 give
1,488 bytes, 105 bytes and line 101, column 5. The 73-byte adapter, its
six relocation fields and every target binding are unchanged, as is
[rebuilt.hex](rebuilt.hex).

These values describe the reconstruction, not #115. Both builds must
still agree on them, and the verifier prints them. The records keep the
helper fragments and the Location file, but not these values. The
target sizes 1,177 and 213 and the native Location
node/src/startup.rs:355:17 remain pinned through the FDE and adapter
records. The previous verifier rejects both pairs of builds. The new
one accepts both without rewriting any file. See
[validation.txt](validation.txt).
