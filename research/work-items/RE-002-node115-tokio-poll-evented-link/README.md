# RE-002 · Tokio PollEvented cancellation

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The existing TCP stream poll comparison at `0x4781080..0x47812bb`
records a 312-byte candidate against the 571-byte FDE. Its bytes,
digest and evidence path remain available in the original packet
and the new comparison checks that failure before placing the new
candidate. Two saved ThinLTO greetings compilations and fresh builds
of both earlier probe trees supplied the same 571-byte STT_FUNC.
471 bytes agree in ET_REL form. All 571 agree after placing the 25
four-byte fields. No mask, padding or target instruction is used.

## Boundaries and placement

[Collector](collect.py) reads actual Rust 1.95.0 AMD64 ELF objects
from the RE-012 async greeting driver with Tokio 1.53.1, checked
overflow, ThinLTO, 8 driver and 24 net-utils codegen units. It
checks the distinct std::io::Error drop symbols and their use by
the anonymous Debug table. It retains literal hashes and typed
location metadata. Rust symbol hash suffixes and the build-specific
path prefix are omitted from the labels. No compiler operand is
edited during extraction.

[Replay](rebuild.py) resolves the three imports by name and uses
the earlier Mio Waker placement. For RawVec growth there are five
GOT aliases, with one immediately after epoll_ctl. The two literals
match their compiler lengths and hashes. The two Tokio locations
match source suffixes, lines and columns. Among 32 compatible
8-byte Error Debug tables the closest to the driver location has
drop helper `0x5cee460`. The 206-byte local drop is the preceding
matching helper `0x4780bd0`. Two separate FDEs at `0x15444d0` and
`0x1544990` agree on the mutex call pair. The unlock helper is
independently exact. The lock role remains inferred from the pair.
The unwind target comes from the timer drop at `0x5cef850`.
The remaining static GOT identities use helpers in the pinned
registry. These choices are placement hypotheses, including the
two proximity choices. The complete measured body is compared only
after linking the candidate.

All 25 shifted fields, 35 alternative bindings including all four
other grow aliases and all 31 alternate table/drop pairs fail.
[Independent checks](verify.py) disassemble the complete FDE with
Capstone, check the recorded external addresses and all changed
digests, and reject a one-bit change at every byte position.

## Reproducibility limits

[Offline results](offline.log) identify the two archived objects
and two newly compiled objects from the historical typed-probe
and limit-shape trees. Those local trees predate intervening
net-utils edits. Current source produced a 156-byte specialization
at the same settings. Other codegen trials are retained below in
the log. An earlier 571-byte dial variant differs even outside the
relocations at offset 49. Public TCP-only probes yielded 144 bytes.
The checked-in ET_REL section and compiler metadata support
offline replay without either old tree. A clean rebuild of that
section from the current repository alone remains open. This
comparison establishes one exact body. It does not establish the
original generic type, full build graph, all transitively called
helpers, or whole-executable equivalence.

## Offline replay

From the repository root use GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-poll-evented-link
base=ff53c67b6ab5d5aa795b390ecdc403e94ff112d2
old=$(mktemp -d)
git show "$base:research/byte-windows.json" > "$old/windows.json"
git archive "$base" research/work-items/RE-012-node115-tcp-stream-polls/rebuilt.hex | tar -x -C "$old"
python3 -B "$p/rebuild.py" --registry "$old/windows.json" --input-root "$old"
python3 -B "$p/verify.py" --registry "$old/windows.json" --input-root "$old"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

With either saved Cargo output tree, compare the extracted ET_REL
and external metadata against the committed inputs.

```sh
python3 -B "$p/collect.py" --target-dir "$saved/release/deps"
```

With an earlier probe tree containing its original net-utils inputs,
the original offline command is as follows.

```sh
saved=$(mktemp -d)
CARGO_TARGET_DIR="$saved" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
    --offline --release --locked -j1 \
    --manifest-path "$tree/research/work-items/RE-012-node115-async-greeting/Cargo.toml" \
    -- -Ccodegen-units=8
python3 -B "$p/collect.py" --target-dir "$saved/release/deps"
```

## Evidence

Change type is non-UI. The [comparison](linked-comparison.json)
retains all exact, earlier negative and control hashes. The
[log](offline.log) records the measured sizes and independent
replay. No node execution or live networking was performed.
