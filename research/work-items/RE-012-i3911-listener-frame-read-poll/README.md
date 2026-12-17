# RE-012 | A distinct rebuild for the listener frame-read poll

Issue #3911, component `transport`. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The sole bounded question is the complete FDE `0x2b788e0..0x2b79e2e`
(5,454 bytes), the listener frame-read poll. Base commit:
`4301661a4886f776a2dbc28e1b244fdb780f167c`.

**This is a validated partial, not a match.** The candidate is 6,036 bytes.
No registry entry or acceptance gate changes. In particular, the existing
`node115-fp-frame-read-2b788e0` extent mismatch is not replaced by this body.

## New evidence

The registered candidate in
[RE-012-node115-frame-read](../RE-012-node115-frame-read/README.md) reuses the
same 5,130-byte RPC body for the listener. The later
[RPC partial](../RE-012-node115-rpc-frame-read-poll-partial/README.md) improved
the RPC body but explicitly did not try the listener. This packet builds a
separate listener candidate from that snapshot with `tcp-reports`, one driver
codegen unit, and seven net-utils codegen units.

The same Capstone comparison measures every retained body. Immediate branch
and call targets and RIP displacements are normalized. The loose score also
normalizes registers and stack slots. These scores measure instruction shape,
not call-target or data equivalence.

| Candidate | Bytes | Instructions | Exact sequence matches | Loose sequence matches |
| --- | ---: | ---: | ---: | ---: |
| Node #115 listener | 5,454 | 1,001 | — | — |
| Registered legacy body | 5,130 | 957 | 360 | 532 |
| Selected 7-unit body | 6,036 | 1,121 | 607 | 957 |
| `#[inline(never)] transfer` control | 5,959 | 1,106 | 482 | 806 |
| `#[inline(never)] measure` control | 6,180 | 1,137 | 491 | 836 |

Thus the selected body is a substantial shape improvement, but its extent and
raw bytes still differ. The legacy measurements are in
[legacy-listener.json](legacy-listener.json), selected and RPC-control results
in [records.json](records.json), all 24 profile results in
[sweep.json](sweep.json), and both source-boundary controls in
[outline-transfer.json](outline-transfer.json) and
[outline-measure.json](outline-measure.json).
[cgu7.diff](cgu7.diff) retains the normalized instruction differences and
[rebuilt.hex](rebuilt.hex) the unmodified compiler body.

Counts 7 and 9–14 produce the same 6,036-byte body. Counts 4 and 5 produce
6,055 bytes with 607 exact and 956 loose matches. Count 1 produces the
6,078-byte RPC-like body. Counts 6, 15–17, and 21–24 produce 5,050 bytes but
only 430 exact and 635 loose matches. No profile produces the native extent.

## Source and dependency identity

The `net-utils` directory is the experimental snapshot inherited from
`RE-012-node115-rpc-frame-read-poll-partial`; it is not proposed as a replacement
for `src/net-utils`. The selected source restores both outlining attributes
after the controls. `Cargo.toml` pins seven net-utils codegen units.

Exact lockfile versions are patched to repository vendor directories so the
packet builds with an empty registry. `signal-hook-registry` 1.4.9 is retained
under `vendor/` with its upstream license because Tokio full features resolve
it and the repository has no vendored copy. No package was added or upgraded; patch metadata only pruned duplicate or unused lock entries.

The RPC control at one net-utils codegen unit reproduced the inherited result
exactly: 6,078 bytes against 6,077, with 1,061 exact and 1,087 loose matches.
This anchors the build method before the listener-specific profile sweep; see
[rpc-cgu1.json](rpc-cgu1.json). The `frame` record is the RPC control at the
selected 3-unit boundary.

## Reproduce

Requires Linux x86-64, Rust 1.95.0, Python 3, and Capstone 5. All builds and
checks are offline. `check.py` verifies the complete target SHA-256 before
reading the ELF. Build twice from this packet path and expect no record drift:

```sh
p=research/work-items/RE-012-i3911-listener-frame-read-poll
for out in work/i3911-listener-a work/i3911-listener-b; do
  sh "$p/build.sh" "$out"
  python3 "$p/check.py" "$out"
  python3 "$p/check.py" "$out" --frame
done
python3 "$p/sweep.py" work/i3911-listener-sweep 1 7 24
(cd "$p" && sha256sum -c --quiet MANIFEST.sha256)
```

`check.py --diff` prints normalized differences. `sweep.py --write` regenerates
`sweep.json`, and `check.py --write` refreshes the selected records and body;
neither is part of an ordinary verification run.

## Limitations and next step

The native listener still differs around the header deadline, timer cleanup,
stack slots, and drop glue. The comparison does not place object relocations,
resolve native referents, compare LSDA tables, or link a whole image. No aligned
byte comparison is claimed across unequal extents. The remaining work is to
isolate the listener-specific deadline and drop instances while preserving the
RPC body, then re-run relocation and unwind checks before any registry credit.

Only static target parsing and independently authored Rust compilation were
used. No captured executable, public peer traffic, chain action, signing,
private key, provider probe, or hosted CI was used.
