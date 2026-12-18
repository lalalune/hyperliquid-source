# RE-012 | Do the current listener sources close the two bind extents?

Issue #3927, node-runtime. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `b7cd2a305eb13049ab5916d074605205a733acb4`.
All addresses are virtual addresses in the authenticated ELF. This packet uses
static ELF reads and independently authored Rust probe builds only. Neither the
captured node nor a network peer was executed.

## Bounded question and result

The [original listen-bind packet](../RE-012-node115-listen-bind/README.md)
registered both standalone `Listener::bind` polls against one stale 2,550-byte
rebuild. Issue #3927 asks for a rebuild after the later listener changes and
for the new sizes, without presuming a match.

The current source produces one **2,429-byte** poll body in two independent
build directories. This is 121 bytes shorter than the stale candidate. Both
native extents remain different, so both registry rows stay
`comparison_mode: "extent-mismatch"`; there is no aligned-byte, raw-equal or
relocation-qualified credit.

| Target FDE | Native extent | Prior source | Current source | Delta | Result |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x2a64130..0x2a64bd7` | 2,727 B | 2,550 B | 2,429 B | -121 B | unmatched extent |
| `0x2b905a0..0x2b91042` | 2,722 B | 2,550 B | 2,429 B | -121 B | unmatched extent |

The current source body SHA-256 is
`6acdee099ca8d71b5cb5f87d9868b3ed78eedd668eee42eca00e902319aeb9f9`.
The target body hashes are retained independently in [records.json](records.json).
[rebuilt.bin](rebuilt.bin) contains one source copy for each registry row, at
decoded offsets 0 and 2,429.

## Method and observations

[verify.py](verify.py) authenticates the target through the existing registry
helper, finds the unique mangled `Listener::bind` poll `STT_FUNC`, takes each
native extent from its exact `.eh_frame` FDE, and retains complete source and
target bodies. It does not infer boundaries from comments or seeds. The source
profile is the original probe's Rust 1.95.0 release ThinLTO profile with
overflow checks, 24 codegen units for `net-utils` and eight for the probe.
The probe uses locked Tokio 1.53.1 and the current in-tree listener sources.

The old `proof.py` and its records remain unchanged as historical evidence. Its
hard-coded argument-cache relocation offsets describe the old body and reject
the current body before comparison. This packet deliberately replays only the
two requested bind extents; it does not weaken the old verifier or silently
rewrite its other matched and mismatched functions.

As a regression check, the later delay-poll replay still reproduces all three
matched bodies from both new build directories: 2,694/2,694 placed bytes and
75/75 relocation fields, with zero residual fields. This validates that the
current probe inputs remain consistent with the existing delay evidence. It
does not add bind credit.

## Inferences and limitations

The combined current-source rebuild reduces the candidate extent but does not
close either function. This experiment does not attribute the 121-byte change
to one individual commit, identify the remaining inlining differences, or prove
that Tokio's source attributes match the captured build. The medium follow-up
for closing both polls remains open. The node-runtime identity gate remains
false and no progress gate changes.

No aligned comparison is reported for unequal extents. No partial prefix is
registered. Call destinations, data, vtables, unwind behavior and whole-ELF
identity remain outside this bounded result.

## Offline replay

Use Linux x86-64, Python 3.12.3 and Rust 1.95.0 (`59807616e`, LLVM 22.1.2).
The locked crates must already be cached. All compilation, comparison and test
commands below run offline.

```bash
set -euo pipefail
p=research/work-items/RE-012-node115-listen-bind
for dir in work/i3927-listen-bind/listen-a work/i3927-listen-bind/listen-b; do
  for bin in listen-bind timer; do
    CARGO_TARGET_DIR="$dir" RUSTFLAGS=-Csave-temps \
      cargo +1.95.0 rustc --release --locked --offline \
      --manifest-path "$p/Cargo.toml" --bin "$bin" -- -Ccodegen-units=8
  done
  python3 -B "$p-current/verify.py" "$dir"
  python3 -B "$p-delay/rebuild.py" "$dir"
done
python3 -B "$p-delay/placement.py"
python3 -B -m unittest \
  tests.test_node115_listen_bind_current \
  tests.test_node115_listen_bind_delay -v
make verify
make catalogue
make catalogue-check
(cd "$p-current" && sha256sum -c MANIFEST.sha256)
```

To regenerate retained records from the first build, run
`python3 -B "$p-current/verify.py" work/i3927-listen-bind/listen-a --write`
before the read-only replay. The second build must reproduce the same files.

## Controls and validation

- Two independent Cargo target directories reproduced the 2,429-byte body and
  identical records.
- The verifier rejects an empty/stale JSON record, an appended source byte and
  a one-bit source-body mutation.
- Four focused Python tests bind both registry rows to their own source offset,
  target hash and unmatched-extent mode.
- Six existing delay tests pass, including shifted operands, one-bit changes
  and cross-compilation-unit controls.
- At the initial `4d40b86032c5b4edf041c3d920ffc4c0fb5083f6` base,
  `make catalogue` and `make catalogue-check` rechecked both source hashes and
  extents successfully. No window became raw-equal or relocation-qualified.

## Refreshed-base blockers

After moving the same two rows to the refreshed base above, all ten focused
Python tests still pass. Repository-wide checks are blocked by unrelated
pre-existing records outside this issue:

- `make catalogue` and `make catalogue-check` reject the pinned digest for
  `research/work-items/RE-004-i3908-a-perp-amounts/records.json` before writing
  generated output.
- `make verify` authenticates the target and imports, then rejects an existing
  packet digest for `../../../src/node115-base/src/l1_map.rs`.

This change does not repair those other components or include unrelated
catalogue drift. The two new evidence pins and focused registry tests are
validated independently. See [validation.txt](validation.txt) for exact output.
No captured execution, public node traffic, signing, private keys, chain data
or paid dataset sync was used.
