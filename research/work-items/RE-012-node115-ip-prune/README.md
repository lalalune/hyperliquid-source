# RE-012 | How does the IP permit registry prune and look up an address?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The changes to [admission](../../../src/net-utils/src/ip_semaphore.rs)
and [its tests](../../../src/net-utils/src/ip_semaphore/tests.rs) use
the existing [shared map](../../../src/node115-base/src/l1_map.rs).
The comparison starts at the two calls made after the UTC check in
`0x47849c0`. All addresses are ELF virtual addresses.

## Target observations

The timed attempt calls the sweep at `0x4784abd` when maintenance is due,
then calls the entry lookup at `0x4784ae0`. Both outcomes of the UTC check
reach the lookup. See the [admission sites](../RE-012-node115-ip-admission/records.json)
and [interval evidence](../RE-012-node115-utc-cadence/README.md).

* The compact path calls `0x476aea0` at `0x476c302`. Its first and subsequent
  comparisons load the limit through a pointer at `0x476af05` and `0x476af83`.
  The tree path calls `0x4765b30` at `0x476c453` and `0x476c4f6`. At
  `0x4765ba6` the packed count loads from allocation +48, shifts right one
  bit and branches on equality with the referenced word.
* Starting at `0x476c307` and `0x476c45f`, each exit tests the tree tag
  together with an unsigned length below 32. Both conversion paths call
  `0x477c880` and `0x4766fc0`. The entry routine at `0x476bf70` can also
  convert a short tree. It searches the sorted ring at `0x476b4e0` before
  the miss path compares length with 63 at `0x476c066`. A hit in a full
  64-entry ring keeps its representation. The 65th distinct key promotes it.
* The later call at `0x4784aee` reaches `0x476fb90`. The vacant path checks the
  limit, allocates 56 bytes and initializes the shifted count at +48.
  Tree insertion reaches `0x475dfa0` from `0x476fc7d`. Compact insertion
  calls `0x476ad70` at `0x476fcbe`.

## Reconstruction and controls

A borrowed retention predicate now serves both representations. The
compact arm passes it through `retain_mut` and the tree arm passes it to
`retain`. Only the available count matters. Even a closed slot with exactly
the configured count is swept. A deliberately excessive count survives.
The conversion after retention implements the strict threshold on both
exits. These Rust names and the shape of the predicate are inferences.

The [prior comparison](prior.json) preserves the complete 682-byte
rebuild against the 851-byte sweep. Its 944-byte compact loop disagrees
outside relocation fields at offsets 102, 103, 227, 228 and 229.
The new sweep matches 815/815 bytes outside its nine fields and 817/851
bytes raw. Its compact loop matches 892/892 outside 13 fields. The
shared map lookup matches 701/701 outside 12 fields and 702/749 raw.

[Replay](registry.py) follows full ThinLTO symbol references and verifies
that each selected function occupies a complete section and each
target a complete FDE. The [records](records.json) contain target bytes,
hashes, relocation offsets, resolved destinations and the raw comparisons
with [rebuilt bodies](rebuilt.hex). Only four-byte PC32, PLT32 and
GOTPCREL fields with addend −4 are masked. It verifies imports, PLT and
relative slots, panic strings and source locations including offsets
into merged string data. It tests a one-bit change at each unmasked
byte and a separate displacement change at every masked operand.

Two build directories agree on 23 functions covering 16,659 bytes,
including 15,744 equal raw bytes and 15,731/15,731 equal bytes outside
fields. Only two complete functions match raw. Eight earlier windows
are cross-checks. The new entries cover the transport sweep, the
foundation map lookup and 13 Rust library specializations used by
this registry. They add 1,600 first-party and 11,504 library bytes.
No milestone changes.

The node outlines the occupied/vacant dispatch. In this build its work
is split between the timed caller and a 366-byte tree helper. The
740-byte target dispatch has no claimed counterpart. The caller
(825/1,289), promotion (420/419) and compact insertion (300/299)
remain unequal in extent. The recursive insertion match follows the
vacant branch in both builds. It gives no credit to those parents.
No argument about original identifiers, complete memory layout, whole
transport coverage or ELF identity follows from these comparisons.

## Reproduce

Use Rust 1.95.0 (LLVM 22.1.2), cached dependencies and Python 3.14.
The existing locked admission probe uses ThinLTO, overflow checks and
jemalloc. GNU objdump 2.47 was used with `-d -Mintel --no-show-raw-insn`
over the selected FDEs. Replay reads the ELF directly. The probe is
compiled only. With the revised foundation lock callback, 15 driver
codegen units reproduce the sweep and map records. Replay the
[earlier lock diagnostics](../RE-012-node115-lz4-timing/README.md#prior-builds)
with their saved helper. Those controls also run the registry replay.

```bash
p=research/work-items/RE-012-node115-ip-admission
o=research/work-items/RE-012-node115-admission-diagnostics
d=research/work-items/RE-012-node115-ip-prune
for out in work/transport115/a work/transport115/admit-b; do
  CARGO_TARGET_DIR="$out" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
    --config profile.release.package.ip-admission.codegen-units=15 \
    --manifest-path "$p/Cargo.toml" --offline --locked --release --bin ip-admission -- \
    --remap-path-prefix=src/../../../../src/net-utils=net_utils
  python3 -B "$d/registry.py" "$out"
done
for opts in '' '--all-features' '--release --all-features'; do
  cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml $opts
done
(cd "$d" && sha256sum -c --quiet MANIFEST.sha256)
```

For the original negative, use an isolated source tree. The diagnostics
check preserves the original rows and accepts only the recorded sweep
substitution with the corresponding offsets and sums.

```bash
tree=$(mktemp -d work/prune-before.XXXXXX)
mkdir -p "$tree/src/net-utils/src" "$tree/research/work-items"
for dep in "$PWD"/src/*; do
  if [ "${dep##*/}" != net-utils ]; then ln -s "$dep" "$tree/src/"; fi
done
cp -r "$p" "$tree/research/work-items/"
cp "$o/ip-semaphore-before-prune.txt" "$tree/src/net-utils/src/ip_semaphore.rs"
CARGO_TARGET_DIR="$tree/out" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
  --manifest-path "$tree/$p/Cargo.toml" --offline --locked --release --bin ip-admission -- \
  --remap-path-prefix=src/../../../../src/net-utils=net_utils
python3 -B "$d/registry.py" "$tree/out" --prior
python3 -B "$o/check.py" "$tree/out"
```

## Evidence

- Change types: non-ui
- Test results: [Offline excerpts](validation.txt) cover 44 default transport tests, 98 all-feature tests each in debug and release and the separate release reporter test. The [earlier repository run](../RE-012-node115-admission-diagnostics/validation.txt) failed in 79 of 1,793 files and predates the sweep change.
- Proof of change: The old and new builds reproduce both the five differing compact-loop bytes and the corrected branch. Both current builds reject 15,731 instruction mutations and 232 redirected operands.
- Runtime logs: [Synthetic tests and static replays](validation.txt) exercise a wrapped ring and a tree with IPv4, mapped IPv6 and native IPv6 keys, closed and over-limit slots, weak ownership and lookup after pruning. No capture was run. No public network, credentials or chain actions were used.
