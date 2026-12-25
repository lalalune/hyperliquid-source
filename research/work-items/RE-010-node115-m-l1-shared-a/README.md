# RE-010 #3914 · l1-shared system address predicate

Can independent Rust recover the missing instruction order in the complete
0x421a680..0x421a732 FDE? Base bf0aa906413e5f939677e90712503e713629347f,
Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [agent tracker packet](../RE-010-i3914-agent-tracker-emulation-115/README.md)
links lalalune/hyperliquid-source issue 3914 to this component. The local
reconstruction gap is valid. No live issue metadata was queried. On this
revision byte-coverage.json has zero l1-shared extent mismatches and no
window starting here. The seed catalogue is empty. The residual ownership
verdict lists this function by constants. FDE index row 75781 gives 178 bytes,
confirmed directly by readelf. The [previous predicate probe](../RE-010-i3914-system-address-predicate/README.md)
already established the semantics and reported 27 differences outside RELA.
The new result closes those differences in an independent MIT build.

## Offline replay from root

```sh
p=research/work-items/RE-010-node115-m-l1-shared-a
python3 "$p/replay.py" && (cd "$p" && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, pyelftools 0.32, GNU binutils 2.42, rustc 1.95.0
(59807616e 2026-04-14). Replay runs readelf -wf and -rW on
artifacts/node/115/hl-node and these builds with a temporary directory under work.

```sh
tmp=$(mktemp -d work/predicate.XXXXXX)
rustc +1.95.0 --edition=2021 -O -C overflow-checks=yes "$p/predicate.rs" --test -o "$tmp/tests"
"$tmp/tests"
rustc +1.95.0 --edition=2021 -O -C overflow-checks=yes "$p/predicate.rs" --crate-type lib --emit=obj -o "$tmp/probe.o"
```

Only the independent test runs. The numeric oracle checks seven boundary
examples and 10,240 single-position substitutions around two addresses.
make doctor completed. make verify passed signature and import checks then
stopped at the preexisting tools/elf_index.py packet digest mismatch.

## Observations and interpretation

Three RIP-relative calls at 0x2c352f4, 0x557975b and 0x557babb use
RELATIVE slot 0x64e7b70 pointing here. The first two SIMD compares use
0x451390 (four 0x22 bytes then twelve zeros) and 0x450f20 (sixteen 0x22
bytes). The following two memcmp calls use GLOB_DAT slot 0x64dfb50.
The inferred predicate accepts twenty 0x22 bytes or a 0x20 prefix followed
by eleven zeros and a big-endian index below 99,999. Preparing the range
with a prefixed upper endpoint, then writing its index before the lower
endpoint, reproduces the store sequence at +0x52..+0x74.

body.bin is the original compiler section. comparison.log retains every
raw differing offset and three corruption results. Only the four object
RELA fields differ (two PC32 and two GOTPCREL, four bytes each). Replay
checks the constants and import and evaluates S + A - P at the observed
layout using the GOT slot for the import. All 162 unmasked bytes agree
and all 178 agree after binding. candidate.json is a registry shard
and uses the placed bytes of RE-010-i3914-l1-shared-relocations-wave2. replay.py checks its
own row, before placement, in generated-candidate.json.
No original source identity, caller behavior, loaded libc equivalence,
whole ELF, registry change or gate completion is claimed.
