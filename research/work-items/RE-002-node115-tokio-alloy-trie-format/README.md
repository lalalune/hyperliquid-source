# RE-002 · HashBuilder, Nibbles and static Bytes in node #115

LLD reproduced all **6,994 / 6,994 bytes** of 22 complete FDEs with no
fields excluded. These results use the observed Linux x86-64 layout of
`artifacts/node/115/hl-node` with SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All 22 replace earlier partial comparisons at
`ae426263c698f1fdc50e7723d6ae819865c853af` for a gain of 365 raw bytes.

| Compiler section | Hexadecimal starts | Bytes per FDE | Fields per FDE |
| --- | --- | ---: | ---: |
| HashBuilder::root | `141fdb0`, `1441a60`, `5bc6ba0` | 340 | 9 |
| HashBuilder::add_leaf | `14253c0`, `1447070`, `4313ef0`, `5bcc1b0` | 508 | 13 |
| Bytes static_clone | `1425750`, `1447400`, `5bcc540` | 30 | 1 |
| Debug for Nibbles | `1425780`, `1447430`, `43c5a00`, `5bcc570` | 322 | 4 |
| Debug for &Nibbles | `1435800`, `144d140`, `14550d0`, `5bd6b90` | 319 | 4 |
| Debug for &&Nibbles | `1435940`, `144d280`, `1455210`, `5bd6cd0` | 322 | 4 |

The [fresh object bytes](input.bin) match 6,531 raw bytes, including 57
operand bytes, and 6,474 / 6,474 outside the 130 compiler fields. The
[linked sections](linked.bin) come directly from rust-lld. The
[report](links.json) preserves per-body comparisons and control failures.

## Placement evidence

The [checker](check.py) uses the unmodified release-control objects from
the [genesis build](../RE-002-node115-tokio-alloy-trie-storage/README.md).
The inputs include alloy-trie 0.9.5, nybbles 0.4.8, ruint 1.20.1 and
bytes 1.11.1. It scans every equal-length FDE twice, replacing the potential
operands with 00 or ff before identifying candidates. Address sets are
identical in both passes.

* Four standalone formatters and four adjacent pairs of reference
  formatters correspond in order to eight copies of the compiler's
  literal pair. Both reference bodies use the same pair. The nearest
  compatible ruint LowerHex body supplies the helper address. Cycling the
  eight literal assignments invalidates all 24 format-string fields.
* The four add_leaf bodies correspond in order to four contiguous runs
  of the old-value label, new-value label and empty node byte, four source
  descriptors for each of two panic sites, and four groups of existing
  log and update functions. The descriptor scan checks source suffixes,
  lines and columns against the compiler objects. For reserve calls, the
  nearest of 37 registered 127- or 142-byte reserve functions to the
  group's LowerHex helper is used. The first such helper is 127 bytes.
  Its placement does not establish equivalence to the 142-byte variant.
* Three root bodies immediately precede compatible update entries at the
  next 16-byte boundary. The corresponding three local Bytes tables have
  five RELATIVE entries in the compiler's order. The clone, static drop
  and uniqueness helpers lie immediately before the local Nibbles body.
  The two shared conversion functions have existing exact anchors.
  Split 16-byte constants are selected from the merged pool before the full
  32-byte constant to distinguish them from the two halves of that entry.

These are layout hypotheses. The digest-checked [anchors](anchors.json)
come from `504e51cc9ddaea02a126e6725826e4251cdb4758`. The log, update
and retention functions are partial comparisons and receive no new credit.
The remaining anchors in that file had exact registrations. The link also
uses the [earlier placement code](../RE-002-node115-tokio-alloy-trie-link/README.md)
and [helper scan](../RE-002-node115-tokio-alloy-trie-helpers/README.md).
Original source identity, the complete dependency and the whole ELF remain
unresolved. No scope or completion gate changes.

## Offline replay

From the repository root use the storage build prerequisites and set `c`
to its archive directory. GNU as and Rust's LLD 22.1.2 are required.
The last check in each iteration also accepts an existing storage output
and a new destination. No node, probe or isolated link is executed.

```sh
set -eu
p=research/work-items/RE-002-node115-tokio-alloy-trie-format
s=research/work-items/RE-002-node115-tokio-alloy-trie-storage
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
out=$(mktemp -d "$PWD/work/alloy-format.XXXXXXXX")
for k in first second
do
    python3 -B "$s/build.py" --archives "$c" "$out/$k"
    python3 -B "$p/check.py" "$out/$k" "$out/$k-link"
done
cmp "$out/first-link/link/normal" "$out/second-link/link/normal"
```

An initial link using bare `.debug_` section names failed in LLD. The
replay uses the `.trie_` prefix for all projected sections. The two builds
reproduce the same linked ELF and section bytes. Only compiler-local
numeric `.llvm.` suffixes differed between the raw reports. Each run
saves `raw-symbols.json` in its output directory. After linking and
checking the code, the shared JSON report omits those suffixes.
[offline.log](offline.log) records both original report hashes and
suffixes. Controls reject 6,994 individual byte flips, 44 shifted starts,
130 displaced fields and 24 cyclic literal substitutions.
