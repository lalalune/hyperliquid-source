# RE-002 · JSON sequence and map access visitors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Rebuild 90 SeqAccess::next_element and 124 MapAccess::next_value_seed
specializations from the [Wave 20 B](../RE-005-node115-wave20-serde-json-b-census/)
compiler probe. The [windows](windows.json) retain the 152 B IDs
and the 62 earlier [Wave 20 A](../RE-005-node115-wave20-serde-json-a-census/)
IDs. Check all 276 prior records for exact compiler bytes and field
geometry. Keep all aliases found in the same codegen unit. Compiler
symbols describe the 16 selected sections. The original payload
types remain unknown.

## Placements

Recheck the independently linked 303-byte
[sequence lookaheads](../RE-002-node115-json-container-lookahead-link/)
and 102-byte [peek errors](../RE-002-node115-json-reader-error-copies-link/).
The lookup at each measured start has exactly one lookahead within
one MiB. Each lookahead supplies the peek error, read.rs line 570
column 9 location and overflow panic slot from its linked instructions.
These predict the first field of all 90 sequence methods and three
of the four fields of each map method.

The remaining direct call transfers control to the payload method.
Find candidates using only separate FDEs. All 214 starts have
incoming direct references from 160 disjoint functions.

* Enumerate the 48,761 FDEs from 365 bytes to under 12 KiB.
  Require a call through the overflow panic slot. Check call
  instruction boundaries with Capstone.
* For sequence payloads require at most 3,072 bytes and a call
  to the same peek error. Also include 365-byte wrappers with a
  direct call at offset 317 and the panic call at offset 359.
* For map payloads require calls to both the peek error and
  the sequence lookahead.

| Lookahead | Sequence candidates | Map candidates |
| --- | ---: | ---: |
| 0x1dbe700 | 892 | 591 |
| 0x3f4cb30 | 847 | 563 |

Link every candidate for every start before reading any measured
code. Select the sole full-body survivor in each set. The search
bounds are specific to these probes. The [comparison](linked-comparison.json)
records all pools, FDE hashes and call sites. Each byte of
`mismatches_hex` counts unequal bytes for the corresponding candidate
in the sorted pool. The 149,634 losing candidates produce 470,898
differences. This is whole-body selection. It does not prove payload
identity. Helpers and other witnesses receive no additional credit.

## Results and controls

Compiler bytes agree on 30,572 bytes. Resolving 428 PLT32, 124 PC32
and 124 GOTPCREL fields yields **33,009 of 33,009** with no masks.
All CIE and FDE comparisons pass. The functions have no attached
LSDA. Shifting each binding by eight yields 699 differences.
All 93,000 alternate single bindings fail with 337,356 differences.
Each shifted start and single-byte compiler corruption fails comparison
or invalidates a relocation.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and the cached crates
for the Wave 20 B harness.

```sh
set -e
p=research/work-items/RE-002-node115-json-access-visitors-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two retained Wave 20 B compiler
roots. Neither node nor harness ran. Remaining methods, helper bodies,
data placement and whole-ELF equivalence remain open.
