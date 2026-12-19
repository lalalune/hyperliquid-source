# RE-012 #3927: clap validator vtable shims of the hl-node command line

- Component ID: `node-runtime` (issue #3927).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: origin/main `62e85cec91`. Probe source: the MIT StructOpt model of
  [RE-012-node115-cli-structopt-derive](../RE-012-node115-cli-structopt-derive/README.md), unchanged.
- Claim status: observation (target bytes, FDEs, vtables) and compiled match (seven windows).
- Scope: the seven 5-byte functions that sit in slot 3 (`call_once`) of the `dyn Fn(String) -> Result<(), String>`
  vtables of the clap 2 validators that StructOpt registers for `hl-node`. The validator closures themselves were
  already registered by other packets and get no credit here. Vtable data, the `Rc` allocation and the remaining
  191 unregistered Location-free functions of the node-runtime inventory are out of scope.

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

## Results and limitations

- Seven new node-runtime windows, 35 bytes, relocation-qualified, none raw-equal. No gate changes; identity stays false.
- The pairing of compiled and target shims rests on the closure identification above. The four probe closures
  for `NodeIp`, `Chain`, `ReplicaCmdsStyle` and `User` are not byte-equal to #115 (their stand-in types differ),
  so for those the match covers the shim only, not the probe's closure body.
- The ten vtables listed above (within `0x64aa8d8..0x64aacf8`) are checked as data but not registered as data windows.

Next question: register the ten validator vtables as data windows once a data-window packet can bind their
`RELATIVE` slots to these code windows.

## Reproduce

From the repository root (Linux x86-64, rustc 1.95.0, cached crates; the node binary is only read):

```sh
d=research/work-items/RE-012-i3927-validator-vtable-shims
bash $d/build.sh work/vs1 && bash $d/build.sh work/vs2
python3 -B $d/verify.py --build work/vs1 work/vs2
python3 -B $d/verify.py
(cd $d && sha256sum -c MANIFEST.sha256)
```
