# RE-012 #3927: clap validator vtable shims of the hl-node command line

- Component ID: `node-runtime` (issue #3927).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: origin/main `62e85cec91`. Probe source: the MIT StructOpt model of
  [RE-012-node115-cli-structopt-derive](../RE-012-node115-cli-structopt-derive/README.md), unchanged.
- Claim status: observation (target bytes, FDEs, vtables) and compiled match (seven code windows, 24 data windows).
- Scope: the seven 5-byte functions that sit in slot 3 (`call_once`) of the `dyn Fn(String) -> Result<(), String>`
  vtables of the clap 2 validators that StructOpt registers for `hl-node`. The validator closures themselves were
  already registered by other packets and get no credit here. The 24 48-byte vtables of the validators (the ten
  that name these shims and the fourteen of the String validator `0x561fb30`) are compared as data windows
  (second increment). The `Rc` allocation and the remaining 191 unregistered
  Location-free functions of the node-runtime inventory are out of scope.

## Evidence (node #115, ELF virtual addresses, ends exclusive)

Each shim has its own complete FDE of exactly 5 bytes, is `e9 rel32` followed by `int3` padding, and every
vtable that names it is `[0, 0, 1, shim, closure, closure]`: no drop, size 0, align 1, `call_once` = shim,
`call_mut` = `call` = the validator closure (all pointers are `R_X86_64_RELATIVE` in `.rela.dyn`).

| Shim | Jumps to (registered window) | Argument | Vtables |
| --- | --- | --- | --- |
| `0x561fc30..0x561fc35` | `0x56546c0` validator-node-ip | `NodeIp` | `0x64aa9c8` |
| `0x561fca0..0x561fca5` | `0x564df90` validator-chain | `Chain` | `0x64aac08` |
| `0x561fcb0..0x561fcb5` | `0x56544b0` validator-u64 | `u64` | `0x64aa8d8`, `0x64aaab8`, `0x64aab48`, `0x64aac68` |
| `0x56200f0..0x56200f5` | `0x5654a90` validator-address | `Address` | `0x64aab78` |
| `0x5620100..0x5620105` | `0x56547d0` validator-bool | `bool` | `0x64aaa58` |
| `0x5620110..0x5620115` | `0x5659830` w13 `validate_replica_cmd` | `ReplicaCmdsStyle` | `0x64aa908` |
| `0x56202e0..0x56202e5` | `0x5654920` validator-user | `User` | `0x64aacc8` |

The `u64` shim is shared by four vtables. The probe has four `u64` arguments (three `wei` and `commission_bps`);
that one vtable belongs to each is an inference, but #115 evidently emits one shim per closure type, not per vtable. These seven are exactly the `private-callee;vtable` rows of
set C in [RE-012-node115-node-runtime-function-inventory](../RE-012-node115-node-runtime-function-inventory/inventory.tsv).

## Implementation and comparison

`build.sh` copies the StructOpt probe and builds it with rustc 1.95.0, ThinLTO, checked overflow, `--emit-relocs`,
offline and locked, with the `node` crate in one codegen unit (the probe packet's `node1` layout). The build emits
seven `core::ops::function::FnOnce::call_once{{vtable.shim}}` functions of 5 bytes (`e9` plus one `R_X86_64_PLT32`
field) that jump to `augment_clap::{{closure}}` bodies. `verify.py` identifies the closure behind each compiled shim
independently of the target shim it is paired with:

- by equal normalized body for `u64` (528 B), `Address` (346 B) and `bool` (323 B), which equal the registered
  target validators instruction for instruction;
- by owner type for `Chain` (the only validator of `Args`) and `ReplicaCmdsStyle` (the only one of `RunOpts`);
- by callee for the two remaining `Command` closures: `core::net::parser::Parser::read_ipv4_addr` (`NodeIp`) and
  `<base::Error as Debug>::fmt` (`User`).

Each pairing must be unique. `compiled.bin` holds the seven compiled bodies in table order; `records.json` holds the
target facts, the compiled symbol and relocation, and the `byte_progress.compare` result. All seven are equal outside
the one PLT32 field (1/1 non-relocation byte; 2 or 3 of 5 raw bytes). Two fresh builds give the same linked probe
(SHA-256 `ea756cff...0603bc3`, also equal to a build through the probe packet's own `build.sh`).

Controls (`records.json` `controls`): all 56 single-bit flips of the non-relocation byte are rejected; for every
shim, each of the six other validator destinations is rejected (42); FDE extents of 4 and 6 bytes are rejected
(14). The probe packet's `default` and `clap32` layouts give only six standalone shims (one closure is inlined into
its shim, as the String validator is at `0x561fb30` in #115), so they do not reproduce this set; see `offline.log`.

## Vtables as data windows

The validator vtables of #115 form one contiguous run, `0x64aa8a8..0x64aad28` (1,152 B), of 24 vtables of the form
`[0, 0, 1, shim, closure, closure]`: the ten listed above and fourteen whose shim is the String validator
`0x561fb30` (171 B, registered as `node115-cli-structopt-561fb30`) and whose `call_mut`/`call` slots name its
closure `0x564e0f0` (171 B, `node115-fp-i3927-hl-node-validator-string-564e0f0`). All pointers are
`R_X86_64_RELATIVE` entries with zero-filled fields.

Probe side. The node1 probe holds ten 48-byte vtables in `.data.rel.ro` whose slot 3 names one of the seven
compiled shims; `verify.py` (`probe_vtables`) requires slots 4 and 5 of each to name the closure the shim jumps to
and the three header words to carry no relocation. The count per shim is the target's (1, 1, 4, 1, 1, 1, 1). The
String vtables come from the probe's default layout (`build.sh OUT default`), the layout in which the probe packet
matched `0x561fb30`: `string_compiled` requires exactly one probe `vtable.shim` whose size and normalized
instructions equal the 171-byte target shim, requires every probe vtable naming it to name one closure, and requires
that closure's size and normalized instructions to equal the 171-byte target closure `0x564e0f0`. That probe shim
is named by fourteen vtables, the target's count. In the node1 layout no probe shim equals `0x561fb30` (control in
`offline.log`), and in the default layout only six of the seven 5-byte shims exist, so each layout supplies the
part it reproduces.

`vtables.bin` holds the 24 probe vtables in target order (the ten, then the fourteen String vtables);
`records.json` `vtables` holds, per target vtable, the target and probe slot destinations, the three relocation
fields with the target's `.rela.dyn` addends, and the `byte_progress.compare_data` result (`records.json` `string`
holds the String target and probe facts). Every vtable is `[0, 0, 1]` plus three zero-filled `RELATIVE` slots in
both binaries: 24/24 non-relocation bytes equal, 48/48 raw. `compare_data` checks each recorded slot against the
authenticated #115 `.rela.dyn` (type 8 and addend) and requires that no other dynamic relocation falls in the
extent, so the slots bind each vtable to the shim and closure code windows.

The four `u64` vtables are byte-identical in both binaries, as are the fourteen String vtables; which probe vtable
corresponds to which target vtable (which argument uses it) is not established and does not affect the comparison.

Vtable controls (`records.json` `controls`): all 4,608 single-bit flips of the 24 header bytes of the 24 vtables
are rejected; naming any of the seven other shims in slot 3 is rejected by the `.rela.dyn` check (168); a truncated
40-byte extent and the 48-byte extents starting 8 bytes early and 8 bytes late are rejected (72).

## Results and limitations

- Seven new node-runtime code windows, 35 bytes, relocation-qualified, none raw-equal.
- 24 new node-runtime data windows (`research/data-windows/fp-node-runtime-validator-vtables.json`), 1,152 bytes,
  576 of them relocation fields; all raw-equal. The non-relocation content is only the null drop, size 0 and
  align 1 header; the binding evidence is the `.rela.dyn` slot check. No gate changes; identity stays false.
- The pairing of compiled and target shims rests on the closure identification above. The four probe closures
  for `NodeIp`, `Chain`, `ReplicaCmdsStyle` and `User` are not byte-equal to #115 (their stand-in types differ),
  so for those the match covers the shim only, not the probe's closure body.
- No single probe layout reproduces both the 5-byte shims and the 171-byte String shim; #115's codegen-unit
  partition of the `node` crate is not established.

Next question: the rest of `.data.rel.ro` around the run (`0x64aa800..0x64aa8a8` holds other node-runtime pointers).

## Reproduce

From the repository root (Linux x86-64, rustc 1.95.0, cached crates; the node binary is only read):

```sh
d=research/work-items/RE-012-i3927-validator-vtable-shims
bash $d/build.sh work/vs1 && bash $d/build.sh work/vs2
bash $d/build.sh work/vd1 default && bash $d/build.sh work/vd2 default
python3 -B $d/verify.py --build work/vs1 work/vs2 --default-build work/vd1 work/vd2
python3 -B $d/verify.py
(cd $d && sha256sum -c MANIFEST.sha256)
```
