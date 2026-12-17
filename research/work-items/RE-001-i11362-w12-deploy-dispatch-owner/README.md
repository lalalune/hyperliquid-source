# RE-001 / #11362 / #3929: deploy dispatcher ownership and its zero-identity guard

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker 12; static inspection only. All addresses below are ELF virtual addresses.
Revision, tool versions, repository checks and overlap checks are in `checks.json`.

## Result and ownership rule

`0x55aca20..0x55b271b` is the **recording-layout HIP-3 deploy dispatcher**,
23,803 bytes, 4,797 linearly decoded instructions. Its semantic owner is
first-party **L1 exchange deployment orchestration**; allocate its enclosing
FDE to `exchange`, with `dex-registry`, `assets`, and the standard library as
used/inlined code. This allocation is an inference from the validated caller,
argument, dispatch and callee evidence, not a recovered source symbol.

Do **not** assign the entire FDE to `assets` solely from its `pdi.rs` panic
locations. The existing `RE-001-node115-fde-component-ownership/location-functions.tsv`
and `RE-004-node115-assets-closure/records.json` do so. They are preserved.
The location proves the provenance of an inlined panic operation, not the
lexical owner of its enclosing dispatcher. Similarly, `std/sync/once.rs`
locations do not make this a standard-library-owned function.

The exact original Rust function name, lexical source file, generic parameter
names and concrete recording type name remain **unresolved**: this stripped
body has no such identifying record. `recording` is the established layout
role, not a demangled symbol. No source-file attribution more specific than
first-party exchange deployment is asserted. This is not evidence for assigning
23,803 bytes to a generic dependency instantiated for a first-party type.

The dispatcher role was already documented by
`RE-010-node115-set-sub-deployers-adapter`. The new work verifies that role,
resolves the conflicting path-based allocation at the semantic level, and
follows the user's fallback instruction by inspecting the previously uncovered
callee **`0x55bd0d0..0x55bd190` (192 bytes)**. Its inferred owner is also
`exchange`: the recording-layout deploy dispatcher's zero-identity/check-mode-4
wrapper. It has no source-path reference and is not assigned to a library
based on its SIMD instructions.

## Evidence

`measurements.json` is regenerated from the authenticated ELF. `frames.txt`
independently confirms the four FDE extents using GNU readelf; its first column
is section-relative, whereas the JSON `fde`/`cie` values are ELF VAs.

* Actual `.eh_frame` records, not next-start estimates, describe both large
  dispatchers and the two small wrappers. The primary FDE ends at `0x55b271b`,
  followed by five `int3` bytes; the timed twin begins at `0x55b2720`.
* A whole-`.text` rel32 call/jump candidate scan, validated by disassembly from
  each candidate's enclosing FDE start, finds the primary's one direct caller:
  `0x52563be` in `0x52562e0..0x52563d8`. That wrapper accesses state `+0x14d8`,
  clones the payload through `0x5201f30`, and passes output/state/identity/clone
  to the dispatcher. Its callers are `0x550ba73` in `0x550b430` and `0x55fba68`
  in `0x55faa80`. The timed twin's call is `0x52564be` in `0x52563e0`.
* The primary reads payload byte 0 at `0x55aca50`, indexes the signed-rel32
  table at `0x926c08`, and jumps through it. The corresponding timed table is
  `0x92729c`. The 18 entries retained from each have equal function-relative
  destinations. Eighteen is the existing serializer's established variant
  count; this extraction does not rediscover a Rust enum declaration.
* The type/variant literals `Hip3DeployAction` and `setSubDeployers`, plus the
  serializer anchors at `0x28c2852..0x28c2872`, are independently reread.
  The existing adapter packet establishes their clone/dispatch connection.
  Primary arm 11 uses state `+0x1330` at `0x55acd8b`; the prior timed layout
  uses `+0x7c0`. This is the recording state expansion, not a dependency name.
* All **241** primary call instructions are retained with bytes and operands:
  direct calls and RIP-slot calls resolve **231** sites; **10** register-call
  targets remain unresolved. GOT values are decoded with `R_X86_64_RELATIVE`
  addends, not interpreted as zero from the file's raw pointer bytes.
  Calls include registry lookup `0x446af70`/`0x446b070` and sub-deployer apply
  `0x448cad0`. No whole-callee-closure claim is made.
* Four primary instruction references decode to Rust locations: `once.rs`
  219:20 at `0x55b0f2d` and `0x55b1b04`, and `l1/src/asset/pdi.rs` 32:14 at
  `0x55b1b35` and `0x55b1b49`. The latter two share location `0x64aa638`
  and call different panic boundaries via `0x64df870` and `0x64df520`.
  The relocated path pointer, raw location bytes and instruction bytes are
  retained. These are all recognized locations in the recorded RIP-reference
  census, not proof that no other source location can reach the function.

No RIP-relative LEA candidate, relative pointer relocation, or literal u64
pointer in an allocated non-executable section names any of the four selected
entries. This supplements the direct-call census; it does not prove absence
of dynamically computed callers, conditional branches or other reference forms.

## Related uncovered function: complete static branch behavior

`helper.asm` and the 45 decoded instructions in JSON cover the full 192-byte
FDE at `0x55bd0d0`. Its sole direct caller is `0x55afe15` in the primary
function. It has one call, `0x55bd12a -> 0x55cfa30`, and no RIP data reference.

1. Read 20 identity bytes through `rdx` (16-byte load plus a 4-byte load).
   Packed equality against zero, AND and `pmovmskb` produce `0xffff` exactly
   when all 20 bytes are zero. The comparison and `je 0x55bd138` bypass the
   helper call for a zero identity.
2. For nonzero identity, copy all 20 bytes to the stack, retain state in `rsi`,
   pass a temporary output in `rdi`, the copy in `rdx`, and **4** in `ecx` to
   `0x55cfa30`. This callee's body and the meaning of mode 4 are not recovered
   here; the existing user-entry packet also uses this check boundary with 2.
3. Zero identity, or returned word `0x1a2`, writes only the output word
   `0x1a2`. No claim is made about other output bytes on that path.
4. Any other returned word copies **112 bytes** of the temporary result to
   output and returns. The seven 16-byte transfers are fully visible.

This establishes an observable distinction previously absent from the README
and compared-window records: a zero identity skips the state-dependent check,
and a nonzero identity uses mode 4. It does not establish whether that is
permitted by every caller, assign a security meaning, or reconstruct the check.

## Replay and validation

From the repository root, with Python 3, Capstone 5 and pyelftools installed:

```sh
python3 -B research/work-items/RE-001-i11362-w12-deploy-dispatch-owner/replay.py
(cd research/work-items/RE-001-i11362-w12-deploy-dispatch-owner && sha256sum -c MANIFEST.sha256)
```

Default replay is read-only. `--write` explicitly regenerates measurements.
It uses the repository's `elf_index.sections` and `fde_extents.eh_frame_records`;
their exact hashes are in `checks.json`. No FDE catalogue is assumed authoritative.
Capstone is x86-64, detail enabled, with no skip-data or normalization. Every
selected FDE must decode to its exact length. The complete body hashes, raw
call operands and selected data bytes remain available for review.

Three negative controls mutate only an in-memory helper buffer: invert the
zero branch, change mode 4 to 3, and append one byte beyond the FDE. All must
be rejected by the static anchors/extent validator. The interior-address
boundary control rejects `0x55aca21` as a start. These are checks of static
extraction, not execution or behavioral equivalence tests.

`make -j2 doctor`, `make -j2 verify`, and `make -j2 reproduce` passed; verbose
logs are under ignored `work/w12/`. Final baseline full suite/catalogue checks
belong to the coordinator, as requested. GNU evidence commands and exact
versions are retained in `checks.json`. No captured code was run or emulated,
no source reconstruction was compiled, and no normalization masks were applied.

## Remaining scope

This packet does not close #11362/#3929, change a registry, claim an exact
lexical source owner, or advance a full-scope gate. The classification is a
reviewable semantic ownership recommendation with explicit lexical uncertainty.
Next: recover the recording/direct/timed family of `0x55cfa30` and its mode-4
contract, then use that evidence to refine the wrapper's original name/type.
