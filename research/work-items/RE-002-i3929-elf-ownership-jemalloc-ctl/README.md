# RE-002 #3929: RR04 residual pointers are jemalloc control-tree edges

Component: elf / RR04 data and executable integration. Target: Linux x86-64
hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base/reference checkout: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
Static inspection only; no captured code execution or downloaded source.

## Result and prior work

All **69/69** `self_ptrs_other_static` relocations left by
[RR04](../RE-002-i3929-rr04-data-and-executable-integration/README.md) are child
pointers in one control tree rooted at `0x64da4c0`: **58 named arrays and 11
indexed-resolver descriptors**. This is exact equality of two independently
computed address sets, not classification by address proximity or names.
Traversal reaches 464 named nodes (69 branches, 395 handler leaves), plus the
11 indexed descriptors. Every leaf handler and indexed callback is an exact
FDE start. `<index>` denotes a structural path placeholder, not an actual key.

Prior [config controls](../RE-002-node115-jemalloc-config-controls/README.md)
and [dispatch construction](../RE-001-node115-lu-dispatch-construct/README.md)
already identify jemalloc and explain individual branches and dispatchers.
This packet does not re-claim those findings. Its missing proof is the complete
RR04 residual-to-tree crosswalk, including callbacks that return additional
named nodes not connected by data relocations. The checked-in seed catalogue
has no inferred-address seeds; actual FDE records are used instead. Searches
for the root, residual slots, and indexed descriptors found those partial
packets but no existing exhaustive residual crosswalk in the available base.

## Binary observations

All addresses are original ELF VAs, without rebasing. `observations.json`
contains all 69 source slots, targets, paths, child counts, 40-byte parent
records, file offsets, original 24-byte RELA records and their file offsets.
These are `R_X86_64_RELATIVE` records: loaded pointers are load-base + addend;
raw pointer storage is not substituted for relocation values.

The named record layout observed by the consumer is tag at +0, NUL-name
pointer at +8, child count at +16, children pointer at +24, handler at +32,
stride 40. The indexed descriptor has zero tag and callback pointer at +8.
The RR04 heuristic misses the former because its first word is 1 and the
latter because its first word is 0; neither starts with a relocation to code
or rodata, and neither has code at +24.

Executable anchors, rechecked as original bytes:

- `0x63a890c` loads root `0x64da4c0`; `0x63a891c` calls the name resolver
  `0x636e340`. Its containing FDE is `[0x63a88a0,0x63a8984)`.
- Resolver FDE `[0x636e340,0x636e817)` reads children +24 at `0x636e39f`,
  tests the descriptor tag at `0x636e3ab`, reads count +16 at `0x636e3b8`,
  advances 40 bytes at `0x636e452`, and tests handler +32 at `0x636e5cc`.
- Numeric resolution parses the segment, verifies the zero descriptor tag,
  and calls descriptor +8 at `0x636e680`; its returned node is used for
  subsequent traversal. The named entry reads the final handler +32 at
  `0x63a892f`. Indexed dispatcher `[0x63a8ff0,0x63a93ba)` also references
  the root/root children; its direct and indirect calls are retained.
- Each of the 11 descriptor callbacks has exactly one RIP-relative LEA
  into `.data.rel.ro`. Its destination is a named node, subsequently
  traversed. The records retain LEA bytes/sites and exact callback FDEs.
  The eight small callbacks return this pointer in RAX conditionally; the
  three arena callbacks carry it in RBX/RBP, potentially replace it with
  zero, then move it to RAX at `0x63792ea`, `0x637989c`, `0x637997c`.

The 11 bridges, which cannot be discovered by following RELATIVE data edges
alone, are:

| Parent path below root | Descriptor | Callback | Returned named node |
| --- | --- | --- | --- |
| arena | 0x64de040 | 0x6379270 | 0x64de060 |
| arenas.bin | 0x64ddf50 | 0x636c7c0 | 0x64ddf60 |
| arenas.lextent | 0x64dded0 | 0x636c7e0 | 0x64ddee0 |
| prof.stats.bins | 0x64ddc10 | 0x636c880 | 0x64ddc20 |
| prof.stats.lextents | 0x64ddb70 | 0x636c8c0 | 0x64ddb80 |
| stats.arenas | 0x64db8a0 | 0x63798f0 | 0x64db8c0 |
| stats.arenas.<index>.bins | 0x64dd420 | 0x636c800 | 0x64dd440 |
| stats.arenas.<index>.lextents | 0x64dd330 | 0x636c820 | 0x64dd340 |
| stats.arenas.<index>.extents | 0x64dd1e0 | 0x636c840 | 0x64dd200 |
| stats.arenas.<index>.hpa_shard.nonfull_slabs | 0x64dbf20 | 0x636c860 | 0x64dbf40 |
| experimental.arenas | 0x64da890 | 0x6379810 | 0x64da8a0 |

Numeric acceptance remains conditional: the simple callbacks compare unsigned
indices against 36, 196, 36, 196, 198 and 63 respectively; prof.stats callbacks
also check mutable flags and bounds 35/195. Arena callbacks depend on mutable
arena state and special indices. Traversing their possible static return
nodes establishes ownership, not that every index succeeds at runtime.

## Replay and controls

From `/home/user/jobs/8`, with the authenticated artifact present:

```sh
python3 research/work-items/RE-002-i3929-elf-ownership-jemalloc-ctl/check.py
make -j2 doctor verify
make -j2 reproduce
```

Python 3.12.3, Capstone 5.0.7, GNU objdump 2.42. `check.py` uses repository
ELF/FDE parsers and Capstone x86-64 detail mode, authenticates the full target,
recomputes RR04's residual predicate, traverses the tree, and compares against
`observations.json`. FDEs are fully decoded without skip-data; hashes and all
direct/indirect calls and jump edges for 14 consumer/callback functions are
preserved. Jump records distinguish in-FDE from external destinations; this
is a static edge listing, not a whole-program reachability proof. The name
resolver's external jump to the separate trap FDE at `0x636e32e` is retained.
No operand normalization or masks. `--write` regenerates observations and is
not the verification command.

Eight in-memory mutations fail: shifted child pointer, swapped config/opt
arrays, zero branch count, count crossing an array boundary, 32-byte stride,
wrong indexed tag, callback at FDE+1, and a root cycle. The positive fixture
uses exact last-child bounds, all 395 leaves, and all 11 indexed bridges.
`offline.log` preserves the passing output. No input artifact is modified.

`make -j2 doctor verify` and `make -j2 reproduce` exited 0; verbose logs are
in ignored `work/worker46/doctor-verify.log` and `reproduce.log`. The full test
suite and catalogue checks are coordinator-owned per the assignment.

## Limits and next question

Observed bytes establish structural ownership and executable consumers.
Jemalloc/type names are an attribution supported by prior packets and the
control names, not recovery of original source types or exact build flags.
Independent Rust implementation, two-build comparisons, leaf behavior,
whole-helper closure and whole-executable identity are **not measured here**.
This does not retroactively certify RR04's other heuristic classes or justify
calling the entire section semantically recovered. No gate or registry change.
Next: validate selected leaf handler semantics against licensed jemalloc
source, retaining these exact control-path-to-handler bindings.

## Main refresh limitation

The initial `git pull --ff-only origin main` failed with
`fatal: fetch-pack: invalid index-pack output`. Before commit,
`timeout 45s git fetch origin main` and a `timeout 55s` retry both exited 124
with empty logs. HEAD and the available origin/main remain the base above.
The overlap check therefore covers that base only; newer-main overlap could
not be verified. This is a networking/refresh limitation, not a passed check.
