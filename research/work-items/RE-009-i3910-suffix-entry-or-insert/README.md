# RE-009 #3910: what fills a vacant row-tracker entry of the block table?

Storage, Linux x86-64 node #115, ELF virtual addresses. Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never run).
One complete function, 0x51eb190..0x51eb7e9, 1,625 bytes. No registry entry and no gate is changed here.

This closes the gap left by [RE-009-i3910-table-entry-count](../RE-009-i3910-table-entry-count/), which matched
five sibling functions and did not reproduce the suffix reader of this one.

## Result

| Check against #115 | Result |
| --- | --- |
| Compiled body outside 41 relocation fields | 1,461 of 1,461 bytes equal |
| Body with every field computed from a named address | 1,625 of 1,625 bytes equal |
| FDE range, CFA program, CIE, personality, LSDA, type entries, `.eh_frame_hdr` entry | equal |

[verify.py](verify.py) does the comparison and [offline.log](offline.log) is its output on a fresh build.
[registry-proposal.json](registry-proposal.json) is a proposed code window; it is data, not a registration.

## Observations

- The only direct call is 0x5828b02, in the block store 0x5828a30. No `.rela.dyn` entry points to the function.
- The leaf node allocated at 0x51eb687 has 0x170 bytes: eleven 32-byte values, a parent pointer and two 16-bit
  fields. There is no room for keys, so the map key has size zero.
- The scan is that of the siblings. It takes the time, opens a raw iterator, seeks to the row key built by
  0x57c48f0 with suffix 0, and steps while the key starts with the prefix built by 0x57c4620.
- After the prefix, no bytes give no suffix, eight bytes give a big-endian number, and any other length gives no
  suffix. Rows without a suffix are still counted and the count saturates.
- The value has tag 0 (empty), 1 (first suffix) or 2 (first, last, number of rows). The table kind at +0x20 selects it
  with the same sets as in the siblings. More than 5,000 rows force the cell 0x64f01c0 and read the clock again.
- Two tests on the option tag remain although the answer is constant on each path: `test al, 1` (0x51eb3e0, 0x51eb412)
  and `cmp rax, 1` (0x51eb3e6).

## Implementation and comparison

[table.rs](table.rs) and [count.rs](count.rs) extend the two files of the sibling packet with a `u64` suffix and the
block table. [build.sh](build.sh) uses the same crates, toolchain and flags, in the `hub` form.

The placed body takes no byte from the target function. Each symbol has an address in the table `REFS`. The field
is then computed from that address, from the `.plt` stub of an import, or from the only `.got` slot that holds the
address. The 41 references are 33 to registered windows, 4 to imports (`bcmp`, three `_Unwind_Resume`) and 4
to addresses without a window: three to the startup cell 0x64f01c0 and one to the rocksdb panic location 0x649e8d0.

| Source control | Result |
| --- | --- |
| `ctl_threshold`: 5,001 rows | 2 bytes differ |
| `ctl_seek`: scan from suffix 1 | 158 bytes differ |
| `ctl_little`: little-endian suffix | 1,609 bytes |
| `ctl_direct`: suffix converted directly from the slice | 1,453 bytes |
| `ctl_one_step`: without the second, empty sequence | 1,485 bytes |

One flipped bit is rejected at each of the 1,461 bytes outside fields. A swapped callee, a shifted field, a changed
panic line and ten changes to code, unwind record or header entry are rejected too.

## Inferences

- The function is `BTreeMap::Entry::or_insert_with`, with the unit type as key and a height as suffix. The names of types and
  methods are inferred.
- The two leftover tag tests come from two steps that each return an optional number and are simplified late.
  The model uses `(0..count).map(..).last()`, as in
  [RE-009-i3910-storage-dec24-range-scan](../RE-009-i3910-storage-dec24-range-scan/), followed by a reduction of an
  empty sequence. The second step has no effect and is a build device. Two other spellings of it gave the same
  instruction sequence in scratch builds. The original source is not recovered.

## Unknowns and limits

- The two files do not give all six siblings. The 32-byte hub instance built from them has the right size
  but 3 bytes outside fields differ from 0x51eb7f0 and 0x51ebd90. Those two stay with the sibling packet.
- The match depends on the rest of the probe. A scratch build without the other three tables and with four more callers
  of this one gave other code, so the probe is not a model of the original crate.
- The order in which `first` and `last` are assigned is not visible here: `ctl_order` gives the same code.
- `REFS` names each destination by its meaning, and the choice was made by reading the target. The probe holds bodies of its
  own for five first-party callees. Three equal the target outside fields: 0x57c48f0, 0x4c3b250 and 0x51b9af0. Two do
  not: the prefix builder (209 bytes, 240 at 0x57c4620) and the read-options drop (58 bytes, 93 at 0x4e50f70). These two are
  covered only by their own windows.
- The rocksdb panic location agrees in line 109, column 51 and path below the crate. Its path prefix and length differ.
- The caller 0x5828a30 is not rebuilt here. Its field at +0xd3 now has a compared callee, but joint linkage is open.

## Reproduce

Linux x86-64, rustc 1.95.0 (LLVM 22.1.2), Python 3 with pyelftools and numpy, libclang 18, offline cargo registry.
`DIR` is a new folder, may be outside the repository and needs about 400 MB during the build.

    p=research/work-items/RE-009-i3910-suffix-entry-or-insert
    (cd $p && sha256sum -c MANIFEST.sha256)
    python3 -B $p/verify.py --self-test                 # committed files only, no compiler
    bash $p/build.sh DIR
    python3 -B $p/verify.py --build DIR --self-test | cmp - $p/offline.log

## Registration

This packet does not register the window. RE-009 #3910 row-count-u64 (e4a50f9a4d) matched the same function
independently, and its window in `research/byte-windows/fp-storage-3910-dec24-row-count-u64.json` is the registered one.
`registry-proposal.json` is kept only as the record this packet checks.
