# RE-002 · #3929 · Serde sequence reader for UserState field a

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Analysis base `c950e84a5cb88ed876bf0cb183f73429d1cd341d`.

## The sequence reader

The [same-extent Wave 2](../RE-002-i3929-harness-same-extent-wave2/)
candidate at index 142, 0x1d706d0, differs at offset 100 outside its
two compiler relocations. An independent [typed probe](probe/src/main.rs)
reproduces the old 109-byte section with Option<bool> and the new one with
a five-variant enum. The absent element is 3 for Option<bool>, 2 for bool
and 5 for the enum. Target and compiler agree at 103/109 bytes directly
and all 101 bytes outside RELA, up from 102/109 and 100/101. The two
PLT32 operands remain zero in [bodies.bin](bodies.bin). The native calls
at +19 and +66 reach 0x1dbe700 and 0x2416260 respectively.

[Comparison data](comparison.json) retain scores for all 202 complete
109-byte .text FDEs. Only 0x1d706d0 and 0x3eee8b0 agree outside the two
fields. The latter calls different destinations and receives no credit.
Controls cover every literal flip, each missing operand, comparison shifts
in both directions and two changed destinations inside otherwise
qualifying fields. The existing census window retains its original ID and
full prior candidate.

## Caller and enum identity

The native caller 0x1e7f640 uses the Expected formatter 0x2420ac0 with
`struct UserState`. Its key method 0x23c0620 agrees across all literals
and 50 jump slots. The ASCII `a` branch emits ordinal 8. The map arm at
0x1e7fd40 checks for absent value 5 and calls 0x2416260. The sequence
path calls 0x1d706d0, then the Option<bool> reader at 0x1d71af0. The
outer projection forces the same typed relationships. Its size differs
from the native caller, 6667 versus 4188 bytes. Only selected field
names, access order and call edges are checked. The other field types
serve as compiler context.

The [old action decoder comparison](../RE-010-alt-action-deserializers/)
maps two outer methods to source 1350, labelled SubDeployerVariant.
Compiling both enum projections reproduces all 718 bytes of this untouched
source object. Each also matches all 638 non-relocation bytes in both
target functions. Both have 20 unresolved relocations.

| Outer | Raw / 718 | Quoted string path | Tagged path | Matcher | Alias table |
| --- | ---: | --- | --- | --- | --- |
| 0x2416260 | 639 | 0x1e1fd30 | 0x1dee3a0 | 0x23c5330 | 0x642f2b0 |
| 0x3c2a060 | 648 | 0x3fb8420 | 0x3f7f170 | 0x3bdd050 | 0x6476060 |

Following operands +128 and +219, then +202 and +176 respectively,
identifies a single matcher in each group. The five-name
SubDeployerVariant control stops at 279 bytes. Both native matchers
are 285 bytes. The UserAbstraction projection agrees across all
non-relocation bytes, both branch tables with 38 destinations, and all
11 strings and lengths in this order.

```text
d default dexAbstraction e disabled i z u unifiedAccount p portfolioMargin
```

These are the two registered exchange UserAbstraction matchers. Their
evidence supports the same first-party owner for both outer functions.
This identification is separate from the sole dependency replacement at
0x1d706d0. The old action source, evidence and comparison totals remain
unchanged. No helper, matcher, caller or additional decoder gains bytes.
Application identifiers and source spellings remain inferred. No
whole-function raw equality or complete link is claimed.

## Offline reproduction

The probe uses Serde 1.0.229 and serde_json 1.0.154 with raw_value and
unbounded_depth from the repository vendor tree. The linker hook returns
without producing an executable. No target or probe runs. Crates retain
their own licenses. See [offline.log](offline.log) for paired builds, an
additional build from the packet source and the static controls.

```bash
set -eu
p=research/work-items/RE-002-node115-serde-user-abstraction
t=x86_64-unknown-linux-gnu
d="$(mktemp -d)"
cfg=(--config 'source.crates-io.replace-with="vendored-sources"' --config "source.vendored-sources.directory=\"$PWD/src/node-runtime/vendor\"")
for i in 1 2; do
    CARGO_HOME="$d/empty" RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0' \
      cargo +1.95.0 rustc --locked --offline --release --target "$t" "${cfg[@]}" \
        --manifest-path "$p/probe/Cargo.toml" --target-dir "$d/build$i" -- -Clinker=true
    objects="$d/build$i/$t/release/deps"
    python3 -B "$p/rebuild.py" --objects "$objects"
    (cd "$objects" && sha256sum tuple_readers-*.rcgu.o) > "$d/$i.sha256"
done
cmp "$d/1.sha256" "$d/2.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
