# RE-009 #3910 · Storage indirect transfers in node #115

**This pass classifies 183 instructions across 63 of the 143 first-party
Storage functions.** The question is which callees or local branches the
register and non-RIP memory operands can name. Direct branches, RIP-relative
calls, dependency functions and whole-program coverage are separate questions.

The input is the Linux x86-64 node #115 ELF, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only static parsing was used. There are no byte masks, new window claims,
registry changes, runtime observations or milestone changes in this packet.

| Binding | Sites | Evidence |
| --- | ---: | --- |
| Single local function | 85 | 72 register GOT loads, two row callbacks, two task drops and nine error destructors |
| Single imported symbol | 41 | 39 `memcpy` and two `memcmp` GLOB_DAT slots |
| Signed relative switch | 15 | 594 cells in seven regions, 120 distinct intra-function destinations |
| Runtime choice with a bounded target set | 12 | Eleven pairs and one triple of error destructors |
| Runtime receiver with an open target set | 23 | Eight writers, two panic payloads and 13 byte-buffer methods |
| Excluded on the observed producer paths | 7 | Six incompatible error tags and one scalar block decoder |
| Unclassified | 0 | The verifier rejects unexpected forms |

The counts classify **instructions**, including code emitted for paths
excluded by more precise value analysis. Two of the 39 `memcpy` bindings are
also excluded by the scalar producer. All nine exclusions carry
`path_exclusion` in [records.json](records.json). A known imported symbol
leaves the runtime implementation and load address open. Likewise a table
entry may repeat a destination or be an unused default. The table census
does not assign execution frequencies or prove all cases feasible.

## Reproduction

From the repository root with the artifact at `artifacts/node/115/hl-node`,
Python 3.12 and Capstone 5.0.7, run

```sh
p=research/work-items/RE-009-i3910-indirect-fp
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -BO "$p"/verify.py
python3 -BO "$p"/verify.py --registry
```

[offline.log](offline.log) records two independent runs on the local staging
tree and a one-core Boat container. Both recompute the exact JSON digest and
reject eight altered inputs. For a separate export use
`python3 -BO "$p"/verify.py --save /tmp/storage-fp-sites.json`.
The default replay works on the historical input list. The extra
`--registry` run requires the same selection in the live byte registry,
which may evolve. It also checks the extents and body digests of all 18
distinct numeric function endpoints and the 22 functions in the observed
Bytes tables. Of the 18, 17 belong to Foundation and one belongs to Info API.
Of the 22 methods, 21 belong to Foundation and one belongs to EVM.
These ownership labels come from the registry. Similar generic bodies can
have different labels or concrete types.

[inputs.json](inputs.json) fixes the root IDs, addresses, actual FDE ends,
body hashes and switch region metadata. The source selection was
`node115`, `component == "storage"`, without a `dependency` key. The three
auxiliary switch regions serve other decoders used in the proofs. The
verifier recomputes all 25,901 instructions in 116,420 bytes, yielding 160
calls and 23 jumps. No site PCs are taken from an existing reachability
export. Each site records its owner, PC, operation, operands, classification,
mechanism, numeric targets, imported symbols and supporting instructions.
All numeric addresses are link-time virtual addresses.

## Reaching definitions and bindings

[flow.py](flow.py) decodes whole FDEs and reconstructs direct successors,
conditional fallthroughs, signed switches and exception edges from LSDA
call-site ranges. Known non-returning helpers suppress ordinary fallthrough.
The backwards register search follows aliases and whole-register copies
through structural predecessors and respects SysV volatile-register
clobbers. The stack search covers explicit overlapping writes in fixed
frames. Special cases such as out-parameters and aggregate copies have
separate instruction checks. This assumes valid Rust objects and stack
discipline, preserved callee-save registers and no unmodeled alias writes.

[bindings.py](bindings.py) checks that each accepted register target has a
unique reaching 64-bit GOT load and an ELF RELATIVE or GLOB_DAT relocation.
The signed switches use a RIP-relative table base, scaled dword load, sign
extension and addition. Partitions use the next decoded dispatch base or
the containing registered region's end. Every cell lands on a decoded
instruction boundary in the owning FDE.

The two calls at `0x22b62ae` and `0x22b6335` use the incoming RCX spill.
Both wrappers `0x273bb10` and `0x273bd20` push the address of the 168-byte
copy helper `0x2774990` as the third stack argument. Six direct call sites
in `0x22b7510` and `0x22b6cd0` forward that argument. The reference census
checks decoded near calls and jumps, RIP-relative LEAs in FDE-covered text
and RELATIVE slots. It cannot preclude arbitrary computed entry points.

The point task factory `0x2b3ddb0` places `0x6449510` at offset 16 of the
1,152-byte allocation copied from its stack. At `0x2a193fc` and `0x2a19564`
the handle loads the table at +16 and invokes +32, which resolves to
`0x2b1cbc0`. This assumes a valid original or resumed point-task state.
The formatter tail calls instead obtain the writer method at +24 from
the supplied Formatter. Panic payloads load a nullable drop entry from
their own erased vtables.

## Error and buffer dispatch

[errors.py](errors.py) follows 34 producer functions to seven ErrorImpl
constructors. The vtable pointer passes through a stack word and a vector
copy into the allocation's first word. All six table entries are checked
against RELATIVE relocations and FDE starts. The first method handles the
drop. Eight callers reload the error from a spill on a landing-pad path.
The bounds assume the inspected aligned format arguments, result tags,
non-null error convention and valid vector capacities. A directory vector
cannot have the reserved error-niche capacity. The returned sets are
conservative for these paths and need not be realizable in every caller.

[decoders.py](decoders.py) verifies the six generic error destructors.
Their JE branches require tag 2. The concrete failure producers supply 4.
The slot deletion case additionally follows the prefix scan through the
96-byte result rows and the sole observed direct caller `0x3c27d10`.
For the seventh excluded dispatch, [methods.py](methods.py) checks that
`0x22ebab0` always writes 2 into the outer result before returning. Removing
the contradictory JNE edge at `0x183e7c8` disconnects `0x183ebd5`,
`0x183ec31` and `0x183ed8f` from the entry.

The two contract clone sites use slot zero of the input buffer's table.
Their four drops can receive the clone result or the empty fallback
`0x648c7d0` whose +32 method is `0x44e5d40`. Three decoded contract
payload cleanups and four archive header cleanups use the same four-word
buffer layout. The archive path follows the nested block and header
visitors, the 768-byte header copy, and the field at header +64. Seven
visitors under `0x31a0a10` and `0x18be2a0` expose the following tables.

| Table | Clone at +0 | Drop at +32 |
| --- | --- | --- |
| `0x6403fc0` | `0x161bd20` | `0x161bce0` |
| `0x6404008` | `0x161bcf0` | `0x161bc50` |
| `0x64040c0` | `0x161c5d0` | `0x161c3f0` |
| `0x64040e8` | `0x161c620` | `0x161c4c0` |

Those are concrete producer observations. Individual length guards and
the choice of visitor restrict which buffer can actually reach a given
cleanup. The replay leaves per-site targets open for these erased receivers.
Matching all 183 instructions to mechanisms still leaves wider reachability,
unobserved producers, runtime selections and whole-node equivalence open.
