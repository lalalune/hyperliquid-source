# RE-007 #3916 · RawMarginTable field dispatch on #115

Worker new23-child-risk-042, Linux x86-64, tested base
989d665b6bf56d0d1cff0bdaa12b744fb720b766. Static input
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Finding for the coordinator

Two foundation windows labeled “caller not established” in the catalogue
are named-field adapters for the risk table in Hip3DeployAction. Candidate
bindings for the existing rows follow. All addresses are ELF VAs in hex.

| Action entry | slot 4 destination | marginTable call | foundation adapter | nested call | risk entry |
|---|---|---|---|---|---|
| 28c25c0 | 28c293b | 28c29de | 25c8880 | 25c889d | 28983a0 |
| 28c34d0 | 28c384b | 28c38ee | 25c8880 | 25c889d | 28983a0 |
| 28c43e0 | 28c4761 | 28c483c | 25c7f40 | 25c7f62 | 2898900 |
| 28c5160 | 28c54e1 | 28c55bc | 25c7f40 | 25c7f62 | 2898900 |

The first two action entries use the serde_json error specialization and
the last two use rmp_serde. This attribution follows the independently
compiled ContentSerializer type and the direct calls. The action-wire
rows include two previously compared copies with different initializer
destinations. Each pair converges on one adapter despite that difference.

## Observed and inferred

* The byte discriminant selects a signed table-relative offset. Each
  fourth-index arm loads Hip3DeployAction and insertMarginTable, passes
  variant index 4 and field count 2, and has two conditional exits before
  the final field. The fallthrough supplies dex (length 3, action +8)
  then marginTable (length 11, action +32). The adapter moves RCX or R8
  to RSI before calling the table writer and tests the result byte against 28.
* The two writers pass the table address and then that address plus 24
  to field serializers whose object symbols identify String and the tier
  vector. The three object literals match target data. This implies action
  offsets +32 for description and +56 for marginTiers on these paths.
  These are in-memory field addresses, not wire offsets.
* The exact child package risk_state_codecs_bin builds recon. Its main
  has a GOTPCREL call to risk_state_codecs::exercise_all. The child uses
  tikv-jemallocator as global allocator. The library's margin::exercise
  uses an illustrative tuple variant. Its table bodies are useful anchors,
  but the four target paths carry named fields. No production CLI, tuple
  layout, allocator identity, or specific JSON formatting mode is inferred.

## Acceptance and limits

The verifier checks the digest and reads eight .eh_frame_hdr entries,
CIE encoding and FDE ranges against work/index/node-115-fde.tsv. It uses
Capstone for the selected dispatch, branches, RIP data and direct calls.
The six outer comparisons use source bodies and relocation records from
RE-010-alt-action-serializers, including reusing one source per peer pair.
RE-007-node115-risk-state-codecs previously matched the two inner bodies.
Here both are rebuilt through b/Cargo.toml. The log contains their object
hex and every relocation with abbreviated helper names. Types 2, 4 and 9
are PC32, PLT32 and GOTPCREL, all four bytes with addend -4. GOT addresses
identify slots only. No target operands are inserted into compiled code.

Across 15,886 previously registered bytes, 2,388 raw bytes differ, all
inside 2,440 relocation bytes. The two adapter fields account for six
differing bytes of eight. Flipping one low displacement bit in each private
input copy must fail the decoded destination check even though the broad
mask allows it. No other helper equivalence, exhaustive incoming-reference
census, cleanup semantics, runtime behavior, or full risk gate is claimed.
No new byte credit or ownership changes. Only this README, verify.py,
offline.log and their manifest are intended changes.

## Replay from the repository root

```sh
p=research/work-items/RE-007-node115-new23-child-risk-042-proof
python3 "$p/verify.py" > work/replay042.log
cmp "$p/offline.log" work/replay042.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The script builds with RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -A warnings"
and CARGO_TARGET_DIR under work/build042 using
`cargo +1.95.0 build -j2 -q --offline --locked --release --manifest-path src/node115-risk-state-codecs/b/Cargo.toml --bin recon`.
No captured executable runs. The log records tool versions.
`make doctor` passed. `make verify` verified 39 imported files and pinned
repositories then stopped on an unrelated packet digest mismatch for
src/node115-frame-stream/src/lib.rs on the tested base. The initial
f9da05f51b checkout instead stopped at src/node115-agent-erase-state/nonce.rs.
