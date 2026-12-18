# RE-007 #3916 · Does the oracle tracker tree erase a four-word value?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8ae4bbff0a. Risk allocation, rust-alloc dependency.
Independent MIT instantiation with Rust 1.95.0 sysroot alloc (MIT OR Apache-2.0).
The [duration removal study](../RE-015-spot-mark-callers-115/duration-removal/)
tested removal behavior. Here the complete BTreeMap::remove specialization
and its two direct Rust dependencies are compared in one compiler run.

## Evidence

ELF VAs, exclusive ends. Both 0x366e7a0..0x366ebd1 at 0x366eb77 and
[0x366f900..0x366fbe4](../RE-007-node115-reference-oracle-boundaries/)
at 0x366fae6 call 0x3ce7650..0x3ce793b with an owner field at +0x78.
The capacity niche selects the tree call at 0x3ce7677 with RSI advanced by
eight and the key in RDX. These are selected decoded xrefs. They do not
establish exclusive ownership.

The complete .text FDE 0x3902270..0x39023e0 maps to file
0x3901270..0x39013e0. Null root and unsuccessful search branch to
0x3902387, storing zero at the output. Success decrements the map length
at +16 at 0x3902300. When the helper sets the stack flag, the code
loads the child at +0x220, decrements height, clears the child's parent
at +0x210 and passes 640 and zero to the deallocator. The presence
word and 32 payload bytes use different stores. At 0x390239b and
0x39023a3 two unaligned reads supply the stores to output +8 and +24.

## Implementation and comparison

[erase.rs](erase.rs) uses a 16-byte tagged key and an opaque four-word
value. The type names follow [the search study](../RE-015-spot-mark-callers-115/duration-search/).
Keeping multiple methods reachable retains the out-of-line searches.
The [existing locked manifest](../../../src/node115-risk-margin-table/Cargo.toml)
supplies only tikv-jemallocator 0.6.0 and its dependencies. No new Cargo
graph or recovered original build flags are assumed.

| Complete FDE | Raw equal | Outside RELA | Decoded CFI rows |
| --- | ---: | ---: | ---: |
| 0x3902270..0x39023e0 | 336/368 | 336/336 | 10 |
| 0x35bf930..0x35bfa82 | 338/338 | 338/338 | 8 |
| 0x35bb810..0x35bbae6 | 718/726 | 718/718 | 8 |

Only the first row is newly registered, one relocation-qualified
dependency, zero first-party credit. The second has prior search
evidence and the [third has an existing registration](../RE-002-node115-btree-remove-link/).
All three lack an LSDA. CFI compares interpreted rows relative to each
start. [records.json](records.json) records offsets, symbols and targets.
Each normalization covers a zero four-byte compiler field with addend
−4. Every signed displacement in the target must independently resolve
to the listed destination.

* PLT32 offsets 42 and 106 call search_tree and remove_kv_tracking.
  Both PLT32s inside the latter point to 0x35a0680.
* GOTPCREL offsets 230, 339 and 364 select 0x64df4a0, 0x64df830
  and 0x64df730. RELATIVE records bind them to 0x635de30,
  0x1680c10 and 0x1680e60. The compiler symbols imply sdallocx,
  unwrap_failed and panic respectively.
* PC32 offsets 333, 346 and 353 select 0x6468da0, 0x797dd4 and
  0x64650f8. Compiler and target agree on the 33-byte height assertion
  and both complete Location paths, lengths and coordinates
  (map/entry.rs 614:42 and node.rs 618:9), including path relocation
  resolution on each side.

## Reproduce

From the repository root with work/ available. Python 3.12.3, Capstone
5.0.7, pyelftools 0.33, GNU readelf 2.42. [offline.log](offline.log)
contains commands, versions, full object and ELF bytes and hashes.
The verifier builds the allocator offline once per replay, then uses
two fresh Rust object directories and a clean negative build. The
no-op linker prevents executable production. No captured code runs.

```sh
p=research/work-items/RE-007-risk-oracle-tracker-remove
taskset -c 0-3 python3 -B "$p/verify.py" > work/tracker.log
cmp "$p/offline.log" work/tracker.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
make verify catalogue-check
objdump -dw -Mintel --start-address=0x3902270 --stop-address=0x39023e0 artifacts/node/115/hl-node
```

Initial export uses --write and runs make catalogue after registration.
All 1,432 single-byte mutations, six extent changes and four relocation
corruptions fail. A five-word value emits 685 bytes instead of 368.
The evidence identifies a compatible layout. Field meanings, recursive
helper equivalence beyond these three bodies, exact unwind encoding,
caller equivalence and executable placement remain open. No gate change.
Next resolve the caller's floating threshold and result byte at 0x366e7a0.
