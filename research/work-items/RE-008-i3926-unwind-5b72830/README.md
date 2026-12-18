# RE-008 #3926 · Vote writers and heartbeat unwind tables

Consensus, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d388a6c81b3f67ab1b907c3d327237619cb23793. Can the seven
previously compared Rust bodies reproduce their exception metadata,
including the extra four bytes observed at 0x5b72830?

## Evidence

All ranges are ELF VAs, end exclusive. The two comparisons in each row
use the exact function symbol in the relocatable object and its linked
probe. Each result held across two independent build directories.
[records.json](records.json) contains the target FDE, CIE and LSDA
addresses, resolved record bytes, decoded sites, original hashes and
results. [offline.log](offline.log) retains both runs.

| #115 extent | Bytes | Object and linked unwind fields | LSDA rows |
| --- | ---: | --- | ---: |
| 0x53b2db0..0x53b5295 | 9445 | equal | absent |
| 0x53b52a0..0x53b7785 | 9445 | equal | absent |
| 0x5afe850..0x5afe99f | 335 | equal | absent |
| 0x5afe9a0..0x5afebc4 | 548 | equal | absent |
| 0x5a53da0..0x5a540f3 | 851 | equal | 12 |
| 0x57d7420..0x57d7554 | 308 | equal | 3 |
| 0x5b72830..0x5b72b2e | 766 | equal at five codegen units, padding at 16 | 4 |

The two [global writers](../RE-008-i3926-global-vote-53b2db0/README.md)
share one unlinked body. The local placement of the buffered and vector
instances reverses across builds. Repeating the helper comparison selects
the symbol for each target independently of address order. These writers
and the [payment pair](../RE-008-i3926-vote-payment-5afe850/README.md)
have no exception table in the compared extents.

In the [cleanup](../RE-008-i3926-heartbeat-drop-5a53da0/README.md)
the first slice call at 0x5a53e1b lands on 0x5a54063 on unwind.
The second at 0x5a53e26 has a distinct landing pad at 0x5a5405e.
The cleanup call of the same slice at 0x5a5406c instead has action
index 1 and landing pad 0x5a54092. The nested slice has a corresponding
action index 1 for the call at 0x57d753c. Both tables decode that
index to filter -1. The index is local to each table.

For the [collector](../RE-008-i3926-heartbeat-collect-5b72830/README.md)
the first four calls, through allocation at 0x5b7291c, have no local
landing pad. Later iteration and classification at 0x5b72a13 and
0x5b72a26 share 0x5b72b04. The reserve call at 0x5b72ab0 lands two
bytes earlier at 0x5b72b02. Capstone confirms both endpoints of all
19 ranges and each nonzero landing pad are instruction boundaries.
32 calls fall in those ranges including rows without a landing pad.

## Comparison and controls

Using the same query9.rs and dependency libraries with five root codegen
units preserves the entire unlinked body, all ten field positions, kinds,
addends and referenced symbols. The original object has one FDE starting
at .eh_frame +0x20. Its 88-byte record ends at +0x78. The five-unit
object has four FDEs. Its last starts at +0x8c and ends at +0xe0 after
84 bytes. The change is consistent with LLVM rounding the last record
to eight bytes. The resolved call-frame tail including augmentation is
68 bytes on #115 and in the five-unit build. The 16-unit build has 72
bytes ending in four additional DW_CFA_nop. check.py requires that
specific negative result. No padding is trimmed for equality.

The comparator authenticates #115, requires complete FDE ranges,
rechecks both body hashes and compares both unlinked and linked code
outside the original ELF relocation fields. The 884 four-byte fields
across seven extents come from the four earlier censuses. See those
packets for call and data placement checks. The repository unwind reader
resolves CIE, personality, LSDA and type references. The CIE personality
pointer and LSDA type pointers are compared by referent, the FDE LSDA
pointer by table content. check.py checks the full remaining bytes and
decoded actions. Each resolved CIE, CFA and LSDA byte is flipped in
turn and must be detected. Separate controls shorten the range, replace
the personality and change the type tuple. These controls exercise the
resolved comparison, without modifying the captured file.

## Reproduction

From the repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7,
Rust 1.95.0 (59807616e). Use fresh paths for builds. The prior packets
supply the locked offline dependencies, staging steps and exact Rust
options. units.sh adds one compilation against each collector dependency
build. Static inspection only. Neither node nor probes are executed.

```sh
d=research/work-items/RE-008-i3926-unwind-5b72830
for n in 1 2; do
    bash research/work-items/RE-008-i3926-global-vote-53b2db0/build.sh work/gvote$n
    bash research/work-items/RE-008-i3926-vote-payment-5afe850/build.sh work/payment$n
    bash research/work-items/RE-008-i3926-heartbeat-drop-5a53da0/build.sh work/beat7solo$n
    bash research/work-items/RE-008-i3926-heartbeat-collect-5b72830/build.sh work/query9/clean$n
    bash "$d/units.sh" work/query9/clean$n
    python3 -B "$d/check.py" work/gvote$n work/payment$n work/beat7solo$n work/query9/clean$n
done
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Limits

Seven distinct extents, 21,698 bytes including two dependency instances.
No additional window, byte credit or gate change. These are separate
probes. Equal resolved unwind fields leave physical addresses, global
layout, exact compiler partition and runtime behavior open. The five-unit
replay binds six internal E8 calls in the linked collector. Its reserve
helper still qualifies (142 bytes). Its iterator is 502 vs 534 bytes
and its classifier 908 vs 1194, the same gaps as in the 16-unit probe.
Next check whether the classifier can retain its standalone import
boundary while the collector keeps this unwind layout.
