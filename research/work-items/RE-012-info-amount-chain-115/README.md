# RE-012 #3921 · From a market limit to its quoted amount

Component info-api. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 684960c7b4. All addresses are linked ELF VAs, ends exclusive.
Static analysis only. No target or compiled probe executed.

## Result

The [previous formatter](../RE-012-i3921-info-api-rebuild-amount-body/README.md)
differed at 118 bytes after placement. [amount.rs](amount.rs) adapts that MIT
implementation with an early empty return and an explicit one-byte case.
[ser.rs](ser.rs) uses the resulting function from a separate crate through
Serde Serialize. It reproduces the [previous wrapper](../RE-012-i3921-info-api-rebuild-amount-wrapper/README.md)
with its actual formatter in the same build. The two extra string entry
points provide sibling uses of Serde string formatting.

| Selected FDE | Raw equal bytes | RELA fields | Placed equal bytes | Same-length matches outside fields |
|---|---:|---:|---:|---:|
| 0x44a61d0..0x44a6312 | 290/322 | 8 | 322/322 | 1/160 |
| 0x2edf980..0x2edfa63 | 201/227 | 7 | 227/227 | 3/111 |

Two relocation-qualified bodies, zero completely raw-equal. Total 491/549
raw, 549/549 placed. The formatter has other consumers. Allocation to this
component follows the observed call path and does not imply exclusive use.

## Evidence

* The call at 0x2f00e58 in the response selector targets 0x2ef6820.
  That body calls 0x2eb1920 at 0x2ef6871. Its first and subsequent tuple
  paths call 0x2edf980 at 0x2eb1a3d and 0x2eb1bd7. See the earlier
  [query links](../RE-001-node115-integration-20261217/info-query-links/README.md)
  for the maxMarketOrderNtls attribution.
* The wrapper uses GOT 0x64e5bd8 at 0x2edf995. Its RELATIVE addend
  identifies the compiled formatter. Quotes surround a call to the escaped
  contents writer at 0x2ecabd0. Two other wrappers, 0x24a5b60 and 0x57cdcf0,
  agree outside the relocation fields and use the same formatter slot.
  Their escape and reserve targets differ. Only the directly called copy
  uses 0x2ecabd0 and 0x2ef3770. No credit for either twin.
* The formatter loads the binary64 Display entry through 0x64e0a78,
  references the eight-byte precision descriptor at 0x459898 and calls
  through 0x64df6e8. Empty text branches straight to 0x44a62c4. At
  0x44a6230 a length of one on the trailing-zero path selects a zero
  length store. Otherwise a suffix of .0 stops trimming. The four-byte
  comparison at 0x44a625f recognizes -0.0 and replaces it with a fresh
  three-byte 0.0 string. These tests constrain compiler output even
  where Display might never supply the corresponding input.
* The same objects reproduce the full escape writer (552 bytes), reserve
  (142) and finish_grow (233) after placement. They receive no new credit.
  Both the 256-byte escape and 16-byte hex tables match at 0x946dcc and
  0x946ecc. The checker resolves the RELATIVE slots, memcpy import and
  unwind PLT stub. All five CFI streams and LSDA call-site records agree,
  including cleanup at formatter +290 and wrapper +195.

## Comparison and controls

[census.json](census.json) retains both sides, target FDEs, unwind evidence,
symbol names, offsets, placed buffers and alternate destinations.
[bodies.bin](bodies.bin) contains the two unplaced object bodies. Each
four-byte zero RELA field is replaced by the observed destination plus
addend (-4) minus field VA. GOTPCREL uses the slot. No masks are applied
after placement. Only the same-size single-start FDE search ignores these
fields. Moving each destination by one and changing the first opcode are
rejected independently.

Removing the one-byte condition while retaining the empty guard changes
+99 and +100 (cmp 2 / jb instead of cmp 1 / je). Changing precision to nine
leaves the entire unplaced body identical while changing the descriptor
from c5200000700a0000 to c520000070090000. These are compiler controls,
not observations about the original spelling.

## Reproduce

Run from the repository root with two fresh output directories. The build
uses the existing locked dependencies of src/node115-risk-question-entry,
including itoa 1.0.11, and rustc 1.95.0 ThinLTO. The Cargo binary is never
invoked. [offline.log](offline.log) records versions and both replays.
Initial capture adds `--write` to the first census invocation.

```bash
set -e
p=research/work-items/RE-012-info-amount-chain-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --check --edition 2021 "$p/ser.rs" "$p/amount.rs" "$p/top.rs"
for d in work/i23A work/i23B; do
  bash "$p/build.sh" "$d"
  (cd "$d" && sha256sum --quiet -c amount.sha256)
  python3 -B "$p/census.py" "$d"
done
diff work/i23{A,B}/amount.sha256
```

The enclosing collect_seq is unmatched at 1195 versus 1131 bytes.
The report retains both complete bodies and compiler references. Original
types and build flags remain inferred. Display, format_inner, allocator,
unwind runtime, CIE/personality, other users, whole data and vtable layout
and integrated response behavior remain open. No acceptance gate change.
Next isolate the extra empty-sequence close in the tuple writer.
