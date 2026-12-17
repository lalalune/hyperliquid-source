# RE-010 #3914 · l1-shared-03 · unknown AgentTracker members

Linux AMD64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b7afab26968638c5f50e58fd5f8796fe725a398a. Independent Rust, static analysis only.

## Question and source

What consumes an unknown member after its colon? The
[object study](../RE-010-node115-agent-tracker-object-form/README.md)
excluded this path. The [existing compiler comparison](../RE-002-node115-json-ignore-values-link/README.md)
identifies the generic helper. The new tuple-feature callback
`sequence::tracker::ignore_value` can be passed directly to
`sequence::pending::main_map::read_agent_tracker`. Previously callers had to supply
their own logic. The callback preserves the existing extension point.

In src/node115-nonce-key-decode, lib.rs converts decoded hex, quoted.rs uses
node115-json-string-scanner, tuple.rs uses node115-nonce-text for ordered lists,
and sequence.rs builds collections and positional parents. tracker.rs handles
object names. pending.rs handles removals via node115-checkpoint-clock-text,
reverse.rs projects agent-to-user pairs, main_agent.rs reads the two record
forms and main_map.rs threads the unknown callback through both and the tracker.
No new dependency. Ignored strings need no decoded scalar or clock.

## Observations

* The unsigned length check at 0x1ed1356..0x1ed135e sends short names such
  as x to 0x1ed1580. After whitespace and the colon test, the store at
  0x1ed15e3 advances the cursor. Calls at 0x1ed15eb, 0x1f5379a and
  0x1f5c6fb share 0x1d75560. Zero returns branch to their member loops.
* The helper clears scratch length, uses mask 0x100002600, and dispatches
  through 0x5cf050. It saves parent openers at 0x1d75670, checks matched
  closes at 0x1d75918..0x1d75932 and pops at 0x1d75954. The comma path
  at 0x1d75980 distinguishes first and subsequent elements. Object keys
  require quotes and colon. The number call at 0x1d75819 checks spelling,
  including a separate leading-zero path and fraction/exponent digit loops.
* String calls at 0x1d75802 and 0x1d759f7 resolve via RELATIVE slot
  0x64e1328. The 84 signed offsets at 0x946380 route eight simple escapes
  to 0x5c56e10 and u to 0x5c56e6c. The four-digit reader ORs signed
  table contributions and branches on sign. Its caller checks the result
  tag then resumes scanning without inspecting the returned code unit.

## Inference and limits

Use a separate iterative delimiter stack independent of record recursion
depth. Accept an isolated escaped surrogate in ignored strings. Leave
following whitespace and delimiters to the parent. The verifier checks
eight raw PC-relative FDE ranges and selected CFG edges, with full body
hashes in offline.log. It compares Rust consumption to static table
predictions for every escape selector and every byte in each of four hex
positions with other digits zero. The first mutation attempt indexed x
outside the table and raised IndexError. The corrected in-memory q to n
redirect yields one disagreement. Integration tests exercise all three
sites, malformed inputs, suffixes and 512 levels. Container and number
tests are inferred boundary checks. No exhaustive grammar, SIMD scan,
error object, allocation, runtime or compiler identity claim. No new
registerable window. The tracker at 0x1ed1180 remains open, the seven
other checked starts already have catalogue entries. No gate changes.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on base. Run from repo root
with Python assertions enabled and rustc 1.95.0.

```sh
p=research/work-items/RE-010-node115-part-l1-shared-03-proof
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-nonce-key-decode/Cargo.toml --all-features
python3 "$p/verify.py" >work/03replay && diff -u "$p/offline.log" work/03replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: tests/ignored.rs drives the real tracker with the new
callback. probe.rs links the crate built offline by verify.py. 1280/1280
table predictions agree and the altered table fails at selector 113.

Runtime logs: offline.log contains static disassembly and Rust comparison.
tests.log retains the Cargo suite and result lines for 35 passing tests.
