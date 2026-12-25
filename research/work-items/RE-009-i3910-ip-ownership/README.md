# RE-009 #3910 · Which value does the former directory twin at 0x5a2ee00 format?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `5a8dd2bcae`. Addresses are ELF VAs with exclusive ends.
This is a cross-check of a Storage exclusion. Keep `node115-upper-twin-5a2ee00`
under **consensus**. No added window, byte or milestone credit.

[The owner correction](../RE-009-i3910-storage-reference-check/) already
located the IPv4 callback. The new result distinguishes the **borrowed
`node_ip` formatter inside `ValidatorIPMismatch`** from the bare IPv4
formatter in the neighboring arm. Both alternatives give the same unplaced
parent bodies. The actual compiler edges, two Debug field tables and a
second way to recover the address distinguish them. The transport assignment
for the [shared IP methods](../RE-008-i3928-staking-owner-corrections-115/)
is a separate question from this caller-specific adapter.

## Two checks of the 61 bytes

[check.py](check.py) uses the ELF, [compiler.json](compiler.json) and the
repository's ELF and comparison readers. It reads no byte-window registry,
preplaced sample or directory bytes to construct the prediction.

1. Search every same-length indexed `.text` FDE using the **compiler's**
   four-byte RELA fields as the only mask. One of 77 length-301 bodies
   matches the toolchain's `Ipv4Addr` Display from the same build. Both
   dotted-decimal templates agree at `0x16885f0`. Of 347 length-nine
   bodies, 101 have the forwarding form. Four of these tail-jump to that
   formatter through `0x64e1068`. Seven of 218 length-58 bodies match
   the direct method's instruction bytes. Only `0x15b0bf0` refers to one
   of those four thunks. It selects `0x15b8aa0`, compact template
   `0x43b857` and the write slot `0x64df6f0`.
2. The Display parent is unique among seven 2,465-byte bodies. Read its
   field at +0x1c7 to obtain the adapter VA. The compiler's adapter and
   direct method select the same thunk symbol, template and writer. Predict
   the adapter's three displacements from those **direct method** destinations
   as destination minus field VA minus four. At this point no length-61
   candidate has supplied code or operands. The result agrees at all 61
   bytes of `0x5a2ee00..0x5a2ee3d`, SHA-256
   `43af7afc1b325af4cfecc0ec50a8b5c87bdc51ed2043b80bd201d2501e9f2d1e`.
   The unplaced compiler body agrees at 50/61 raw and 49/49 outside
   +0x16, +0x29 and +0x34. This prediction uses the caller's observed
   address operand and assumes the two methods share a thunk copy.
3. Independently of that address operand and shared-copy assumption, scan
   all 97 length-61 bodies. Fifteen agree outside the compiler fields.
   Precisely one references **any** of the four IPv4 thunks. It is the
   same `0x5a2ee00`. The directory candidate at `0x1692bf0` refers to
   `0x1696d50`. It and all three alternate IPv4 thunk placements fail the
   exact comparison. All 61 individual low-bit flips fail exact comparison,
   including the 12 that survive masking.

The reverse scan of `.text` covers E8/E9 rel32, FF 15/25 and REX.W
RIP-relative MOV/LEA. It finds the single LEA at `0x5aa8864` and no
RELATIVE pointer to the adapter. This bound excludes computed dispatches
and unscanned encodings. FDE uniqueness is confined to indexed extents.

## Which argument reaches that adapter?

The same Rust build emits Display `0x5aa86a0` and Debug for a reference
`0x5a2c270`. The respective unplaced results are 2,080/2,465 and
3,417/3,972 raw, with 2,053 and 3,372 equal bytes outside 103 and 150
fields. All 46 signed dispatch entries agree for each method. These
counts use ET_REL sections with zero fields. The packet checks the IP
edges specifically, leaving unrelated parent operands unqualified.

At tag 34 in Display, `0x5aa882a` forms pointers at error offsets +1,
+21, +25. The +21 pointer goes to [rsp+8]. The second argument stores
the address of that slot at [rsp+0x20] and the adapter at [rsp+0x28].
The adapter dereferences its input and supplies a fresh reference to
`0x15b8aa0`. Tag 33 instead uses `0x50d8c80` directly. Both nine-byte
thunks ultimately select the same `Ipv4Addr` Display via the same GOT slot.

| Error field | Offset | Display callback | Debug slot size/alignment | Reference and plain Debug methods |
| --- | ---: | --- | --- | --- |
| validator | 1 | 0x57d1850 | 20/1 | 0x581f7a0 in both |
| node_ip | 21 | 0x5a2ee00 | 4/1 | 0x5a8b000 and 0x2e220e0 |
| expected_ip | 25 | 0x4d9b540 | 8/8 | 0x4d9b540 and 0x22f3a10 |

The third Debug argument is a reference to an option. Its adapter checks
the leading byte and advances one byte for `Some`. The five-byte payload
size is a Rust model property. The table's eight bytes describe the
reference. Both Debug paths render `Ip` and forward to IPv4 in normal
and pretty modes. The serializer's tag 34 at `0x5a75b9d` independently
uses those same names and +21/+25 positions. Its two IP handlers both
pass `Ip` to `0x51064f0`.

The state diagnostic references `0x6451a60` next to the Location for
`node/src/consensus/state.rs` line 123 column 106. The 72/8 table links
plain Debug `0x2e30d40` to Drop `0x2dfa490`. The reconstructed 101-byte
Drop has 93/93 equal bytes outside its two GOT operands. Only tags 16, 19
and 32 reach a payload read. Drop confirms tag 34 requires no cleanup.
It cannot distinguish the four-byte IP representations on its own.

## Controls and limits

- Replacing just `node_ip` by `Ipv4Addr` preserves the unplaced Display,
  reference Debug and Drop bodies including masks and frame records.
  The Display callbacks for tags 33 and 34 become the same nine-byte
  symbol. The `node_ip` Debug vtable selects a six-byte core thunk.
- A tuple `NodeIp(Ipv4Addr)` with the same borrowed Display also preserves
  the 61-byte adapter. Derived Debug emits `NodeIp` instead of `Ip`.
  The length operand differs at +0x28 in both observed 293-byte direct
  methods and +0x2b in the 296-byte reference methods.
- The single-variant `NodeIp::Ip(Ipv4Addr)` model satisfies all tested
  edges. The exact source type name, defining crate and source syntax
  remain inferred. An equivalent wrapper with custom formatting could
  produce the same code. No constructor reachability, wire mapping,
  original Cargo graph, whole binary or runtime equivalence is claimed.

## Replay

The [MIT model](model.rs) combines the
[startup layout](../RE-012-node115-gossip-error-ownership/error.rs),
[Display templates](../RE-008-i3911-consensus-error-display/src/lib.rs) and
[Debug account probe](../RE-008-node115-error-debug/accounts.rs). The
allocator declarations follow the MIT ABCI history probe. Unrelated
payloads and the inner account text are stand-ins. The plain Debug parent
is inspected in the ELF, separately from the compiled reference parent.
See [plain Debug](../RE-008-node115-error-debug/) and
[reference Debug](../RE-008-node115-consensus-error-ref-debug/) for their
existing full comparisons.

From the repository root, with Python 3.12 and Capstone 5.0.7, run the
first three commands for static replay. The optional rebuild requires
rustup 1.95.0 with the Linux x86-64 target installed and the repository's
vendored dependencies. Choose fresh output directories for another run.

```sh
p=research/work-items/RE-009-i3910-ip-ownership
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/check.py"
nice -n 17 bash "$p/build.sh" work/ip-owner-a
nice -n 17 bash "$p/build.sh" work/ip-owner-b
python3 -B "$p/check.py" --build work/ip-owner-a --build work/ip-owner-b
```

[build.log](build.log) records three clean, offline cross-builds, including
a relocated source copy. Local checkout prefixes are shortened to a dot.
The target linker is `/usr/bin/true`. Neither the node nor a target
executable runs. Rust's installed core rlib supplies the compiler's core
body. [capture.py](capture.py) extracts post-ThinLTO function sections,
RELA triples (offset, kind, addend), frame data, source hashes, selected
symbol edges, tables and literals. Every fresh extraction matched
`compiler.json`. [offline.log](offline.log) records raw counts, body
digests, candidate destinations and instruction traces. Frame checks
compare the FDE extent, CIE and CFI after optional trailing four-byte
NOP padding and require no personality or LSDA for the compared methods.
