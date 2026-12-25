# RE-008 #3926 · Which field writer reaches the consensus error report?

Component `consensus`, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `979e2fa219541d989738686f494d3d5c00d0d557`. [Input hashes](inputs.sha256)
pin the main source and comparison inputs. Addresses are ELF VAs with exclusive ends.
The question concerns the extent mismatch at `0x25fbb90`. No gate or new window requested.

## Evidence

The [offline comparison](offline.log) binds incoming calls at `0x25ed4de`,
`0x25eee2f` and `0x2e21a24` to `0x25fbb90..0x25fe526`. The comparison
context for RPC is `0x59f6d88` to `0x5a72eb0..0x5a758ec`. The verifier
reads the PC-relative start and length of each indexed FDE directly
from the ELF. The dispatchers load signed dwords from `0x5f0c44` and
`0x939740`. All 46 name bytestrings and lengths agree in tag order
between these tables and the two new Rust probes.

Four calls to `0x262ca60..0x262cc0e` carry the keys below. The
[control log](controls.log) includes the E8 bytes and literal addresses.

| Tag | Call VA | Key |
|---|---|---|
| 43 | 0x25fbd67 | tx_hash |
| 39 | 0x25fceae | tx_hash |
| 39 | 0x25fced7 | existing_tx_hash |
| 38 | 0x25fd2ef | tx_hash |

A Rust map entry and a struct variant field both give the same **430
unlinked bytes and nine relocation offsets**. Resolving the field at
offset 247 distinguishes them. The LEA refers to `0x6433ca0` for
`0x262ca60`, a serde_json `src/ser.rs` Location at line 747, column 42.
The ordinary map entry reaches line 641, column 42 instead. In #115
the latter coordinates are present at `0x6433b98` for `0x2599420` and at
`0x64a1ea0` for the RPC helper `0x5073b20`. The latter has callers in
tags 23, 38, 39 and 43. A serde_json variant field with the map entry
inlined explains the transaction case. That attribution is an inference.
The result does not identify the original nominal hash type.

The same issue affects 35-byte wrappers. The Round and Validator
probe sections have identical bytes. The conditional tail jumps in
`0x262ca30` and `0x262cde0` lead to different map methods at `0x25b8c60`
and `0x259da10`. [retained.rs](retained.rs) takes both field and entry
function addresses for each proposed type. The comparison checks each
compiled wrapper's own entry symbol before placing it.

## Implementation and comparison

The [registered model](../RE-008-i3926-mempool-event-reports/) measures
10,330 bytes against 10,646. The [IP study](../RE-008-node115-error-ip/)
tracked one path per arm. Here [check.py](check.py) follows both successors
of conditional branches, including reserve paths, up to returns or the
two identified nonreturning panic calls. Ordinary calls are treated as
returning. For the old unlinked section only, the unresolved E9 after the
epilogue at offset `0x77a` is a terminal of unknown destination. Following
the zero displacement into the adjacent tag would misattribute bytes.

Each instruction contributes once to a set of tags that can reach it.
The 39-byte dispatch prefix is a separate row. Counts describe static
control flow and include potentially infeasible branches. They give no
aligned-byte credit for unequal extents.

| Exclusive group | Registered | Probe | Probe with inlined entry | #115 mempool | #115 RPC |
|---|---:|---:|---:|---:|---:|
| 16 Equivocation | 453 | 453 | 453 | 599 | 453 |
| 33 NodeMsgDeserialize | 40 | 292 | 292 | 339 | 292 |
| 40 MissingValidatorSetRound | 149 | 149 | 149 | 372 | 386 |
| 41 BlockTooManyTxs | 144 | 144 | 144 | 435 | 389 |
| Shared by exactly 40 and 41 | 245 | 245 | 245 | 0 | 0 |
| Whole body including all other groups | 10,330 | 10,575 | 10,567 | 10,646 | 10,812 |

The normal probe and RPC target have equal byte counts for 44 of 46
single-tag groups. The numeric groups account for a net 237-byte gap.
Other shared groups change membership with zero net size difference.
The probe shares a decimal call at object offset `0xd2d`. The linked
mempool sites `0x25fc429` and `0x25fc89d` reach `0x2e06970` and
`0x25fba40`. RPC reaches `0x54282a0` and `0x5a5d450`. All four 322-byte
helpers have separate references to identical 200-byte decimal tables.

In the mempool arm for tag 16, the two strings at +8 and +32 reach
`0x25a4a60` at `0x25fc050` and `0x25fc078`. The tag is the sole owner of
the two compound-state guards followed by panic calls through `0x64df730`
at `0x25fd77c` and `0x25fe4de`. Their Locations resolve to lines 747 and
768. RPC calls `0x509a4c0`, then `0x5ab1ac0`, which branches to that same
map entry. These are distinct error paths even with matching field names.

The two build profiles use the existing independent MIT enum and IP
probe, the tuple writer lockfile, itoa 1.0.11, serde_core 1.0.229 and
serde_json 1.0.154. Scratch copies request inline expansion of the line
writer, `serialize_u64` and `write_u64`. The second profile also requests
it for `serialize_entry`. These are compiler experiments. The original
dependency graph and compilation flags remain open.

Across **27 distinct already-compared helper FDEs**, 6,807 of 7,486 raw
bytes agree. Zero whole raw matches, 27 relocation-qualified matches,
zero unmatched helpers. All 6,746 bytes outside 185 four-byte RELA
fields agree. For each section the log lists start, role, size, raw
and fixed counts, both hashes, and decimal offset/kind/hex endpoint.
PC32, PLT32 and GOTPCREL use addend -4. Placing each displacement as
endpoint minus field VA minus four gives full agreement. The verifier
checks literal bytes, selected GOT and Location bindings, and CIE/CFI
content excluding record lengths, CIE and PC links and trailing zero
padding. No two parent bodies are combined. The comparison uses the
inlined profile for `0x262ca60` and the normal one for other helpers.

## Reproduce

Run from the repository root with the authenticated capture and
`work/index/node-115-fde.tsv` from `make fde-index`. Tested on Apple
Silicon macOS, Python 3.12.14, Capstone 5.0.7, pyelftools 0.33 and Rust
1.95.0 (59807616e, LLVM 22.1.2), Linux x86-64 target installed.
[build.sh](build.sh) uses offline locked Cargo, ThinLTO, O3, PIE,
overflow checks and eight probe codegen units. Only compiler tools
and static readers run. No link or execution of a captured program.

```sh
p=research/work-items/RE-008-i3926-pair23-B-error-dispatch
(cd "$p" && sha256sum --check MANIFEST.sha256)
bash "$p/build.sh" >work/dispatch3926.log 2>work/dispatch3926.err
sed -n '/^RE-008 #3926/,$p' work/dispatch3926.log | cmp - "$p/offline.log"
d=$(sed -n '1s/^scratch: //p' work/dispatch3926.err)
python3 -B -O "$p/controls.py" "$d" >work/dispatch3926.controls
cmp work/dispatch3926.controls "$p/controls.log"
rustfmt +1.95.0 --edition=2021 --check "$p/retained.rs"
```

Both repeat compilations per profile agree. Separate build directories
also reproduced both logs. Chrono 0.4.38 warns about its `bench` cfg.
Swapping tags 7 and 8, shifting a table entry inside an instruction,
truncating or extending a parent section, using the wrong panic Location
and flipping the low bit of each placed transaction field byte fail
the controls. All mutations use private memory.

## Results and limitations

The best new extent is 71 bytes short. No parent match, helper coverage
increase, runtime output or consensus acceptance is claimed. The two
full dispatch graphs, bound calls and typed alternatives narrow the
remaining comparison. They leave allocator and hex internals, global
and linked data layout, path prefixes, panic and exception behavior,
transaction admission, and whole-program equivalence unresolved. Next
isolate the two numeric specializations in distinct codegen units and
check the independent string guards before comparing the full parents.
