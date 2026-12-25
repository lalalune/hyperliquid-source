# RE-005 #3927 (component action-wire, #3912): the Action destructor that holds the VoteGlobalAction destructor inline

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run
- Claim status: observation, a relocation-qualified match of one function and an exact match of its four jump tables
- Question: [RE-005-i3912-action-drop-units-2](../RE-005-i3912-action-drop-units-2/README.md) left `0x2ab23d0` open. What
  separates it from the other destructors of the trading `Action` enum?

## Result

| FDE extent | Bytes | Raw equal | Outside relocation fields | Fields |
| --- | ---: | ---: | ---: | ---: |
| `0x2ab23d0..0x2ab36fd` | 4,909 | 4,345 | 4,321 of 4,321 | 147 |

CIE, CFI and the 244 bytes of the exception table are equal too. The types are those of the earlier packets, unchanged.

The jump tables have 90 cells (`0x603870`, the action), 17 (`0x6039d8`, HIP-3 deploy), 11 (`0x603a1c`, spot deploy) and 110 (`0x603a48`, the
global vote): 912 bytes, all equal with the compiled case offsets at the #115 addresses.

## What selects this variant (observations on the rebuild)

- The other rebuilt copies call the destructor of `VoteGlobalAction`. In the object that has this copy nothing else uses it, so LLVM puts it
  into the arm of the vote. That is the fourth table. [run.sh](run.sh) removes the line of the older build script that gives it a user.
- `RegisterAssetRequest2` has a user of its own and stays a call. Without one the function has 4,878 bytes.
- 7 codegen units, as for four of the other copies. This is a number of the probe crate, not of the node.

The callers in #115 are `0x2ac25f0`, a destructor of an async block of node-runtime, and `0x2ae7fd0`, a function of node-runtime. The inventory of
node-runtime counts the function as a private callee. It is registered for action-wire, like the other copies, because its code comes from
the type of that component.

## What this does not show

- Callees are recorded, not claimed. [offline.log](offline.log) lists the 12 that differ from the callee of the same build: stand-in value types of
  some maps, and other compiled variants.
- A destructor shows layout, not names. The names come from `src/node115-alt-trading-action-deserialize`.
- `0x38f74f0` and `0x51c1f00` stay open. Final placement, whole-ELF identity and all gates are unchanged.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, pyelftools, from the repository root with fresh directories under `work/`. Nothing is run
except the compiler; `true` stands in for the linker.

```sh
p=research/work-items/RE-005-i3927-action-drop-vote-inlined
bash research/work-items/RE-005-i3912-action-u8/build.sh work/act0 work/actdeps
bash $p/run.sh work/adv- work/actdeps
python3 -B $p/check.py --build work/adv-
python3 -B $p/check.py | cmp - $p/offline.log
(cd $p && sha256sum -c MANIFEST.sha256)
```

Two builds in different directories gave the same files. Controls: 8 units give 5,142 bytes, and a `VoteGlobalAction` destructor with its own
user gives 4,195. Changed bytes outside the relocation fields, a short body and each of the 228 cases moved by one byte are refused.
