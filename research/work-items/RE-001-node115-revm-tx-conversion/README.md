# RE-001 #3929 · REVM transaction failures to RPC errors

Target Linux AMD64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, vendored-crates, base c6aea93ba7. Can independently
written Rust reproduce the entire empty-attribution S3 converter FDE
[0x5bd74a0, 0x5bd79af) including its 33-way switch and exception table?
All addresses below are linked ELF VAs.

## Observations

The indirect call at 0x2b93583 (ff 15 5f 42 95 03) inside
[0x2b93430, 0x2b938b3) goes through 0x64e77e8, a RELATIVE relocation to
the entry. The converter reads the first word of RSI and dispatches via a
table of signed dwords at 0x940dc0. RDI receives the output. The
[comparison record](comparison.json) lists the 33 destinations in tag order.

* Tag 6 enters 0x5bd758c. Two pointers at +8 and +16 each provide
  32 bytes copied to output +8 and +40. Both allocations are freed.
  The unwind edge at 0x5bd799a guards against dropping tag 6 twice.
* Tag 10 copies 16 bytes from +8, producing tag 0. Tag 21 copies only
  the word at +16 into output +8 with tag 32.
* Tags 31 and 32 reach separate formatting arms at 0x5bd761d and
  0x5bd7784. Both use 0x64ec250, whose RELATIVE addend is 0x5be0180.
  They allocate 56 bytes for a diagnostic and return tag 37 with its
  pointer and the table at 0x64bebe8. The allocated record begins with
  words 2 and 0, has a string at +24 and ends in 0xffff80a500000006.
  The upper dword is -32603 (JSON-RPC internal error). The drop method
  at 0x5bd79f0 tests the first word against 2, then 0, before releasing
  owned diagnostic data. No invalid-tag behavior is claimed.

## Ownership and model limits

The paired fee/balance boxes, fee and funds messages and the real
InvalidTransaction drop match the [input packet](../RE-001-node115-revm-invalid-drop/).
The adjacent diagnostic pool around 0x941000 contains the ErrorObject and
ServerError names, nonce, fee, blob and authorization errors. The image
also contains z_forks/reth-rpc-eth-types/src/fee_history.rs at 0x4421f2.
Together the type-specific switch and RPC diagnostic construction support
a reth-style dependency adapter. The path alone does not identify this
function. The precise fork, original module and lock remain unresolved.

[convert.rs](convert.rs) uses the locked revm-context-interface 41.0.0
input. Output names are inferred. Numbered unused variants preserve the
observed ordinal gaps. Data::Absent(None) models the tag and nullable word
seen in both branches. It is a layout stand-in, not a claim about the
source spelling of optional raw JSON. A simpler Option of borrowed/owned
data generated 1,277 bytes, omitting the null stores and changing stack
locations. The compiler needed separate intrinsic gas arms to reproduce
the branch ordering. No target bytes were placed into compiler output.

The boxed Send + Sync object models only the fat pointer and allocation.
Its 24-byte table prefix has the same raw placeholder, size and alignment,
but lacks the target's additional error methods. Its destructor is 65 bytes
versus 74 at 0x5bd79f0. This is a concrete unresolved helper difference.
The 97-byte input drop agrees with the independently registered compiler
section and gets no second credit. The next question is whether the
full diagnostic type and error trait can reproduce the 74-byte drop and
all method entries while retaining the converter match.

## Comparison

[convert.bin](convert.bin) is the unplaced 1,295-byte compiler symbol.
1,221 bytes agree raw, 1,195/1,195 outside the 25 four-byte PC32, GOTPCREL
and PLT32 fields. Each addend is -4. Replay verifies each decoded target,
GOT RELATIVE addends, the panic text and raw data sections. Equal pointer
placeholders do not resolve nested vtable entries. The 33 PC32 table
relocations, checked separately from code, all agree after interpreting
the addends relative to the switch base. The 52-byte compiler exception
section including padding agrees at 0x3fcb84. CIE/FDE instruction identity,
allocation helpers, formatting implementations, exact vtables, behavioral
equivalence and linked layout remain open. No gate change.

## Reproduce

Linux x86-64, cargo/rustc 1.95.0, Python 3.12.3, pyelftools 0.33.
[build.sh](build.sh) selects two packages from existing locks, uses ThinLTO,
four codegen units and overflow checks, saves compiler objects and suppresses
final linking. Use cached dependencies or cargo +1.95.0 fetch --locked on
the two manifests in that script. From the repository root,

```sh
p=research/work-items/RE-001-node115-revm-tx-conversion
for d in cv-a cv-b; do
    python3 -B "$p/replay.py" --check "work/$d" > "work/$d.log"
    diff -u "$p/offline.log" "work/$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Generation uses --record then --register before make catalogue.
[offline.log](offline.log) retains the comparison and controls for truncation,
opcode and exception corruption, each displacement and switch entries
0, 6, 31 and 32. No target or reconstructed executable was run.
