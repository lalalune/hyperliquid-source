# RE-001 #3929 — Hardfork mismatch pair display at 0x4d9be30

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference d99a5fc8e4. Static only. Consensus allocation. No gate request.

## Evidence

The empty-attribution S3 extent 0x4d9be30..0x4d9be7b is a shared
formatting argument function for the first variant of the error
display at 0x5aa86a0..0x5aa9041. Addresses are ELF VAs with exclusive
ends. census.py verifies the parent FDE and its first 105 bytes.
Dispatch reads the tag byte and indexes the signed table at 0x939df0.
Entry zero points to 0x5aa86b7. The branch takes payload addresses
+8 and +24, spills them, then pairs both references with the same
function loaded at 0x5aa86d2. The template at 0x44eae1 has 42 bytes
and renders `Hardfork mismatch hardfork={} expected={}`. The call at
0x5aa86fe uses 0x64df6f0. This associates the formatting operation
with the two hardfork pairs, consistent with the tag-zero branch in
src/node115-consensus/src/admission.rs and the Hardfork serialization
window at 0x4d522c0. Ownership is inferred from this use.

The pair method dereferences once and passes the first word and the
address eight bytes later to two formatters. The following decimal
offsets start four-byte operands, all with addend -4.

| Offset | Kind | Target | Meaning |
| --- | --- | --- | --- |
| 19 | GOTPCREL | 0x64e0a98 → 0x1689420 | u64 Display |
| 36 | GOTPCREL | 0x64e87e0 → 0x457cee0 | nested formatter |
| 55 | PC32 | 0x438f75 | ten bytes for `({}, {})` |
| 66 | GOTPCREL | 0x64df6f0 → 0x1680500 | core::fmt::write |

The nested 0x457cee0..0x457cf13 method references the same u64
Display slot and write slot, with the two-byte `{}` template at
0x43b857. Its previous twin label came from a 20-byte field display
with unverified destinations. The actual destinations here establish
a one-word decimal formatting operation. No change to the earlier
window or its source attribution is needed to compare this caller.

## Comparison and controls

The independently authored Rust model splits the second-word wrapper
into a separate library to retain its external formatting symbol.
Its names and version/round interpretation are inferences. The pair
matches 59/75 raw and 59/59 stable bytes. The supporting nested
formatter matches 39/51 raw and 39/39 stable. Both STT_FUNC lengths,
CFI programs and absence of LSDA agree. Only compiler relocation
fields are excluded. Each one-bit byte perturbation either fails the
stable comparison or redirects the decoded operand. A short FDE
fails the frame check. census.json retains raw bytes, symbols, CFI,
templates, branch bytes and relocation records.

The probe's mismatch function only checks the lifted template and
formatting argument symbol. It does not reconstruct the entire
2,465-byte parent. Only the pair gets a window. No new credit for
the nested formatter, sysroot callees, GOT entries or global layout.
The concrete parent enum, source-level trait implementation and
uniqueness of this call site remain open.

## Offline replay from the checkout root

```bash
set -eu
p=research/work-items/RE-001-node115-hardfork-pair-display
d=$(mktemp -d work/hardfork-pair.XXXXXX)
for i in a b; do bash "$p/build.sh" "$d/$i"; done
python3 -B "$p/census.py" "$d/a" "$d/b" >"$d/replay.log"
diff -u "$p/offline.log" "$d/replay.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 -B tools/byte_window_overlaps.py
```

Rust 1.95.0 Linux x86-64. Initial capture used --write on census.py
and --register on register.py via the census delta tool, with the
result moved to fp-consensus. No probe or captured code is executed.
