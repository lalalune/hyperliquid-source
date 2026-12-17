# RE-010 #3925: creation key pointers have a closed read-only helper path

- Component: vaults, creation ownership; new MIT static checker and evidence.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `e793190358cd93382fba1e6f4db12538cbcede47`; fetched main
  `a3b36188d87ce1d2586de20425b261b58850664f` once, without merging.
- Claim: observed full-FDE write confinement and six direct caller edges;
  conditional inference of noninterference with caller frame slots.
- Scope: normal calls from two creation bodies through `0x4ef4560` and its
  sole callee `0x4ecead0`. No accounting-arm, authorization or unwind claim.

## Gap resolved and overlap

The creation-ledger packet explicitly assumes that the helper given the
address below the amount and vault slots cannot overwrite those slots. For
inner A and B its only such address is `rsp+0x50`, passed to `0x4ef4560`.
The previous result-footprint packet removes a different channel, the
constructor result, and leaves other helper arguments unresolved.

This packet removes the hash-helper write assumption for those two calls:
**the helper and its entire nested call graph write only their own stack
storage**. This also covers four additional calls in the same bodies, using
`rsp+0x90` and the retained creator at `rsp+0x210`. It does not depend on the
key contents, table contents, flag domain, or the hash result.

Existing listener-hash-tail-update and indexmap hash-link packets establish
algorithm/compiler relationships. They are not credited here again. The new
result is a compositional memory-effect proof tied to creation frame addresses.
The fetched main diff contains the prior result-footprint packet but no new
vault/helper packet overlapping this proof. Catalogue vault scope is accounting
and permissions; seed-candidates contains no inferred seeds. Neither literals
nor inventory are interpreted or changed, so `make reproduce` is not needed.

## Binary observations

All addresses are linked ELF VAs. Actual `.eh_frame` extents, not seed sizes:

| Function | Extent | Instructions | Explicit stores |
|---|---|---:|---:|
| hash wrapper | `0x4ef4560..0x4ef46cb` | 91 | 8 |
| update leaf | `0x4ecead0..0x4ececa7` | 141 | 13 |

The wrapper allocates 72 bytes, writes only within `[rsp,rsp+0x48)`, and
passes that stack address in RDI to its one direct call at `0x4ef45d4`.
The input pointer is copied from RDX to RAX at `0x4ef4564`, retained without
register writes, then passed as RSI; EDX is 20. No branches bypass this setup.
The wrapper restores its frame before returning.

The update leaf never changes RDI. Every explicit store is based on that
unchanged register, has no index or segment override, and fits `[RDI,RDI+72)`.
Its only implicit stack store is the entry push of RBX, below its own return
address. Both returns pop that word and restore the incoming stack pointer.
There are no further calls, indirect jumps, system instructions or hidden
string stores. Both successors of every conditional branch are examined;
all 141 instructions are syntactically reachable. The wrapper has 91 reachable
instructions. The call/return address stores are below the wrapper frame.

Consequently the entire call graph writes strictly below the creation caller
RSP. It cannot write the supplied key or any of the positive caller offsets.
This is stronger than relying on a maximum write width at the key address.

| Caller FDE | Key setup → call | Key interval at caller RSP |
|---|---|---|
| `0x559ac10..0x559c260` | `0x559b7ff → 0x559b804` | `[0x50,0x64)` |
| same | `0x559bc2b → 0x559bc33` | `[0x90,0xa4)` |
| same | `0x559bd6a → 0x559bd72` | `[0x210,0x224)` |
| `0x559e900..0x559ff73` | `0x559f4ef → 0x559f4f4` | `[0x50,0x64)` |
| same | `0x559f93c → 0x559f944` | `[0x90,0xa4)` |
| same | `0x559fa7c → 0x559fa84` | `[0x210,0x224)` |

Each LEA immediately precedes its direct call. The checker decodes each full
caller FDE and checks that these are exactly its direct calls to this helper;
this is not a whole-binary xref census. The amount `[0xb8,0xc0)`, vault
`[0x90,0xa4)` and first-user `[0x210,0x224)` meanings are prior packet findings,
not independently re-proven source type names.

`observations.json` records original bytes of every store, branch and selected
caller edge, body/parser digests, FDE bounds, stack depths and rejected controls.
No complete binary dumps or copied inferred source are retained.

## Replay and checks

From repository root on Linux, Python 3.12.3, Capstone 5.0.7:

```sh
p=research/work-items/RE-010-i3925-vaults-ownership-key-readonly-closure
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`--write` regenerates observations; ordinary replay must match them. The checker
uses ELF/FDE parsing from `tools/x86_115.py`, never its interpreter. It checks
all 834 bytes across the two helper FDEs, builds a conservative CFG, tracks
stack depth at joins and returns, rejects unrecognized instructions, and checks
memory destinations independently of data values. No target code executes.

Capstone 5 reports the MOVUPS memory destination at `0x4ef45bb` without the
write-access flag. The checker therefore also classifies operand-zero writes
from the allowed instruction semantics; the SIMD store is included in the eight
wrapper stores. A dedicated mutation retargets it through RDX and must fail.

Fifteen independent in-memory byte controls cover scalar/SIMD destinations,
state and stack extents, RDI invariance, nested target, local-state setup, input
length and pointer, an unbalanced return, an invalid CFG destination, and three
caller setups. Six interval controls cover exact fit, adjacency, one-byte
excess, negative offset and zero size. No target file is patched. Initial
control-encoding mistakes were corrected before final replay; see validation.log.

`make -j2 doctor verify` passed; full suite/catalogue are coordinator-owned.
No Rust implementation or comparison is claimed. No normalization masks,
matched-window denominator, dependency identity or gate changes are introduced.

## Assumptions and remaining gaps

Normal x86-64 SysV stack/call behavior, mapped valid input and stack storage,
and no asynchronous external modification are assumed. Exceptions/faults are
not modeled. Imported helpers are absent from this closed two-FDE graph.
This proves writes, not exact input read bounds or the numerical hash result.
It does not prove caller reachability from dispatch, signer authorization, or
that the caller input identities were validated.

The direct arm still calls `0x2a8a8e0` with `rsp+0x70`; its map/insertion and
logging helper effects need separate closure. Other lookup/result buffers in
both inner bodies remain open even though this one helper channel is closed.
Next question: bound those lookup outputs and map-insertion effects without
assuming their object sizes. Full node identity and every full-scope gate remain
unresolved.
