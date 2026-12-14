# RE-002 · Tokio Core::poll task pairs

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static replay using the archived Tokio compiler data.

## Result

The [linked code](linked-code.bin) matches 4,010 of 4,010 bytes
across fourteen complete FDEs, including all 186 fields. The
unlinked templates matched 3,253 bytes. The [log](offline.log)
lists each exclusive address range and the [report](linked-comparison.json)
retains all source pointers, auxiliary helper hashes and rejected
alternative images.

## Evidence

* The pinned [runtime census](../RE-002-node115-rust-tls-runtime-census/)
  supplies the unlinked code and original compiler relocations.
  Its licenses and existing negative results are unchanged. This
  replays placement without recompiling Rust. Absent destination
  symbol names remain null. The [builder](../RE-002-node115-tokio-builder-link/)
  at 0x5cf9600 independently checks the TLS offset.
* Among eighteen registered Core::poll methods, identify the
  matching poll, slow join and abort callbacks in separate task
  tables. The poll callback calls the measured entry. Follow
  the slow join callback to a distinct set_stage method.
  One 390-byte method uses the same cleanup helper twice in
  the corresponding stage update. The other thirteen call the
  stage update directly.
* The abort callback leads to a separate task drop. Its first
  direct payload target provides an instruction shape for grouping
  methods. This yields seven disjoint pairs, each supported by four
  tables. Every prediction excludes the entire measured FDE.
  The other four registered methods do not have a qualifying pair.
* For auxiliary helper selection alone, zero displacements on
  external direct branches and RIP-relative memory operands.
  Preserve original and normalized digests. Start with the future
  poll target called by the other member of the pair. Search for
  other complete helpers with the same normalized body. When no
  such candidate is closer to the measured entry than its paired
  method, also test helpers with a shared direct callee shape,
  indirect target sets differing by at most one entry and length
  ratio at most 1.5. Require a unique nearest candidate. Ten
  selected helpers matched by body shape and four by shared callee.
  These locality and similarity rules are hypotheses specific
  to this group, with no general linker-order claim.
* Predict the common fields from the other methods with the same
  relocation kinds. Use unanimous destinations among same-region
  peers for the first two data operands. Every final comparison
  includes the opcode and all displacement bytes without masks.
* [Independent verification](verify.py) checks GNU readelf FDE
  boundaries and RELATIVE slots, Capstone disassembly, 28 task
  tables and 202 helper body digests. All 30 other placements
  failed with 104 differences. Shifting each field by eight bytes
  yields 192 differences. One bit flipped at every byte position
  fails in all 4,010 cases.

This packet establishes local byte equality only. Original erased
future types, crate versions and full package identity remain open.
No captured code ran.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-poll-link
base=a33014b355f5db34786f6a688399d6d453874853
for rep in a b; do
    w=$(mktemp -d)
    git archive "$base" research/byte-windows.json \
      research/work-items/RE-002-node115-rust-tls-runtime-census \
      | tar -x -C "$w"
    python3 -B "$p/rebuild.py" --input-root "$w"
    python3 -B "$p/verify.py" --input-root "$w"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
