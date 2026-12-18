# RE-010 #3919 | Which fields reach the owned pair validator?

Exchange dependency, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ea35af179f. One derived Clone charged to rust-core. No gate requested.

## Evidence

ELF virtual addresses with exclusive ends. The .text E8/E9 scan finds
two E8 candidates to the FDE 0x2b931d0..0x2b932a9. Both are followed by
FF15 through 0x64e7dc8, a RELATIVE to the
[owned name and description check](../RE-010-i3919-exchange-template-guard/README.md).
The checker retains both instruction contexts. Other indirect references
remain possible.

| Caller | Clone | Check | Intermediate |
|---|---|---|---|
| 0x2c5fa80..0x2c607db | 0x2c5ff6e | 0x2c5ff80 | RSP+0x120 |
| 0x2c607e0..0x2c60f5f | 0x2c60c88 | 0x2c60c93 | R13 |

At 0x2c5ff62 the source is RAX+0x30. The clone loads lengths at
+16 and +40. Zero length selects pointer 1 without allocation or
memcpy. Nonempty fields allocate exactly the byte length then copy
from +8 and +32 respectively. Each output capacity equals its
length. The stores at 0x2b93247 publish the second descriptor then
the first. Failure of the second allocation reaches handle_error
at 0x2b93283. Its unwind landing at 0x2b9328b releases the first
allocation iff nonempty and resumes unwinding. No vtable use observed.

## Implementation and comparison

Independent MIT probe with the existing MIT allocator adapter. The
private inline(never) boundary exposes the derived clone. An outer
pair of single-field String wrappers matches. Replacing the fields
with plain Strings preserves the extent and relocation list but
changes 28 bytes outside the fields including register assignment
and output store order. Source types are not uniquely determined.

Two clean builds agree. The STT_FUNC matches 185/217 raw and 185/185
outside eight four-byte operands. Each has addend -4. Placing each as
destination minus field VA minus four yields 217/217. These are observed
link bindings, with the slots checked against the ELF. Helper bodies
and final PLT placement remain outside scope.

| Offset | Kind | Object symbol | Destination |
|---|---|---|---|
| 47, 92 | GOTPCREL | _rjem_malloc | 0x64df480 → 0x6355830 |
| 70, 115 | GOTPCREL | memcpy | 0x64df508 GLOB_DAT |
| 167, 181 | GOTPCREL | raw_vec handle_error | 0x64df498 → 0x141e264 |
| 205 | GOTPCREL | _rjem_sdallocx | 0x64df4a0 → 0x635de30 |
| 213 | PLT32 | _Unwind_Resume | 0x63f0a50 |

The 32-byte CIE agrees after placing the indirect personality field
to 0x64efa28 → 0x5cad7b0. The 20-byte LSDA agrees, including cleanup
[171,185) to +187. The placed FDE matches after excluding the length
and four extra object nops (84 vs 80). Shifted frame addresses fail.
One bit per code byte, each symbol change and both one-byte extent
changes are rejected. The only other same-size FDE matching outside
these fields is 0x5468e80. Its displacements differ and resolve to
the same destinations. It earns no second window.

## Reproduce

From the repository root, Linux x86-64, Python 3, pyelftools 0.33,
rustc 1.95.0 (59807616e), LLVM 22.1.2. Static only. The verifier
uses separate temporary target directories under work/ and the
negative control edits a temporary copy. The unresolved-symbol option
permits object inspection with an external allocator. No image is run.

```sh
p=research/work-items/RE-010-i3919-exchange-outcome-clone
RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all" cargo +1.95.0 rustc -j 3 --quiet --release --offline --locked --manifest-path "$p/probe/Cargo.toml" -p exch --lib --target-dir work/clone -- -Csave-temps
python3 "$p/census.py" >work/clone.log
cmp "$p/offline.log" work/clone.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

census.json retains raw target and negative bytes, operands and unwind
results. bodies.bin is the unplaced object body. Next follow the
accepted result from 0x2c5ff96 into registration. Neither caller is
claimed here.
