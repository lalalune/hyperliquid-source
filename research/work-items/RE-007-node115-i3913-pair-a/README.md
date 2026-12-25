# RE-007-node115-i3913-pair-a · #3913 fees

Can Rust reproduce the complete borrowed MessagePack writer for the optional
`F` value of a user row? Linux x86-64 node #115 only,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. Independent probe in this directory. No registry or gate edits.

Initial base `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`, cached origin/main
`4777e4091375cc1917d6a0fa6e9704853f30d3d7`. The shared checkout moved to
`fb4f397ddf1f5141c760ade4036d4f99407dc2b3` and later to
`c6a201f3d929ab621c6d81e0a853e1f9382fce58` for the logged replay.
The [fees inventory](../RE-004-node115-fees-function-inventory/inventory.tsv#L253)
lists this FDE in set C. [Earlier row work](../RE-004-fees-user-row/README.md)
compared another specialization. [DayParent](../RE-004-fees-day-pretty/README.md)
and the [wave 1 ABI models](../RE-004-i3913-fees-rmp-serializers-wave1/README.md)
inform this field and error layout. All references are from the initial base.

## Evidence

Change types: non-ui

Proof of change: [records.json](records.json) preserves the complete target,
unlinked Rust body, disassembly, relocation symbols, helper and caller records,
unwind data and negative build. The interval was unregistered at the initial base. ELF VA
`0x3c1dc70..0x3c1df4e` exclusive, file offset `0x3c1cc70`, FDE `0xe51650`.
All 187 instructions decode and direct branches land on internal instruction
starts. The only return ends at the FDE boundary.

Test results: Two identical Rust ET_REL objects. **683/734** bytes raw equal,
**734/734** after relocation. One candidate, zero raw matches, one placed
match, zero unmatched. No masks or padding. The CIE agrees byte for byte.
The FDE extent and CFI agree after accounting for its CIE distance and initial
PC. Two Rust tests cover layout and 640 traces, including 128 successes and
512 first-error cases. The coordinator owns repository-wide checks.

Runtime logs: [validation.log](validation.log) contains the offline commands,
versions, hashes, registry checks and results. An initial registry check
assumed every shard lived under research/byte-windows and stopped on an
external shard. The replay follows each root's explicit shard list.
No captured code executed.

### Independent cross-check on main

During review, [DayParent](../RE-004-fees-user-parent/) landed in
`4beb219c336`. Its ThinLTO build and this standard-library sink produce
identical 734-byte unlinked writers. The verifier compares every byte and
all 15 relocation offsets, widths, kinds, addends and destinations. The
model exercises omission, key order and first-error behavior without the
full dependency build. The earlier zero-overlap logs apply only to the four
stated revisions. No additional coverage is claimed.

## Observations and interpretation

* In the FDE starting at `0x3c13960`, the LEA at `0x3c144c5` names
  `user_states` at `0x7b9caf`. The call at `0x3c144f2` passes the +0x888
  address to `0x4196d10`. At `0x41972ad` that function calls `0x3c1bd60`.
  Its key at `0x7bb502` is `F`. The call at `0x3c1bf0b` passes R13+8
  in RSI, the writer in RDX and stack result storage in RDI.
* At `0x3c1dd33`, byte +11 of the writer selects a map or array header.
  The helpers at `0x3d4f6d0` and `0x3d50270` use 0x80 and 0x90.
  The four key calls reach `0x41c6110` (0xa0). Their order is r, b, t, s.
  Map count and value omission agree with ordered equality against zero
  for the four binary64 lanes at +0, the scalars at +32 and +112, and a
  zero dword niche at +104 for the optional payload at +40.
* The rates call at `0x3c1dde5` passes the copied lanes and 15 bytes
  `FeeRateMapSerde` to `0x419fe50`. Both scalars call `0x4199450`.
  Both destination bodies contain the 0xcb marker. At `0x3c1de83`
  the nested writer `0x3c1b380` receives the +40 address and in turn
  calls the rates writer twice. These observations support the UserFeeState
  and trial interpretation. The original Rust names and types remain inferred.

## Implementation and comparison

[state.rs](state.rs) implements the count, omission, order, key selection,
payload handoff and error path. The six non-inlined adapters forward to a
testable sink. `black_box` keeps the writer opaque at those boundaries and a
second dynamic caller keeps the string lengths live. The sink, date niche,
writer prefix and error enum are layout models. No dependency graph, Cargo
lockfile or linker is needed for this std-only object comparison.

[verify.py](verify.py) checks the actual header and CIE/FDE records for ten
functions. It maps ten PLT32 fields by Rust helper name and five PC32 fields
by literal content to fixed target VAs, applies S + A − P with A = −4,
then checks every byte and independently decodes all outgoing references.
Each of 5,872 single-bit target changes fails equality. Substituting array
for map or b for r also fails. Compiling Boolean casts for the count preserves
size and relocation roles but exchanges a subtraction and a load at offsets
+0xa1 through +0xa5. The five differing bytes stay unmatched in that control.

[tests.rs](tests.rs) checks all 16 subsets under both headers, varying the
active rate lane and injecting a failure at each emitted event. Inputs
include signed zero, subnormal, infinity and NaN. These are synthetic traces
against the model. They do not establish runtime or wire equivalence.

## Reproduce

From the checkout root with the installed Rust 1.95.0 toolchain and Python
with Capstone 5.0.7. The optional historical overlap check requires local
Git objects for the four revisions. The verifier writes scratch only to
`work/i3913-pair-a`. Use `--write` on verify.py only to regenerate records.

```sh
set -eu
p=research/work-items/RE-007-node115-i3913-pair-a
w=work/i3913-pair-a
mkdir -p "$w"
export TMPDIR="$PWD/$w" CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true GIT_OPTIONAL_LOCKS=0
sha256sum artifacts/node/115/hl-node
python3 -B "$p/overlap.py" dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07 4777e4091375cc1917d6a0fa6e9704853f30d3d7 fb4f397ddf1f5141c760ade4036d4f99407dc2b3
python3 -B "$p/overlap.py" c6a201f3d929ab621c6d81e0a853e1f9382fce58
python3 -B "$p/verify.py"
rustc +1.95.0 --edition=2021 -Adead_code -O -Coverflow-checks=yes -Ccodegen-units=1 --test "$p/tests.rs" -o "$w/tests"
"$w/tests" --test-threads=1
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Only the writer body is compared. Fixed destinations are target observations.
No helper implementation, full caller set, vtable, global layout, component
ownership decision or identity gate is claimed. Next compare the 1,314-byte
rates helper at `0x419fe50` against a Rust writer including its mode branch.
