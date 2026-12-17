# RE-002 #3929 · Who supplies the message and data to rpc_err?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Component build provenance,
`z_forks/reth-rpc-server-types` caller boundary. Addresses are unbased ELF VAs,
ranges half open. Static only.

## Observations

[Inventory](../RE-002-node115-vendor-inventory/inventory.json) lists only
`src/result.rs` for this fork. [Build provenance](../RE-002-build-provenance/provenance-115.json)
records one directory hit at file offset 0x43804f. The verifier independently
reads that NUL-terminated path, the RELATIVE addend at 0x64bee70, length 43,
line 143, column 18 and the LEAs at 0x5bdaa39 and 0x5bdaa2b in the
[wave 5](../RE-002-i3929-zforks-byte-matches-wave5/README.md) 301-byte
rpc_err window. The latter selects "serializing String can't fail".
Wave 5 already reports 245/245 outside 14 relocations. No new credit for it.

* Only one E8 rel32 in .text resolves to 0x5bda990, at 0x5bdd40e.
  No .rela.dyn RELATIVE addend equals that entry. Indirect or inlined
  consumers remain possible. [Raw instructions](offline.log) show tag
  0x16 entering 0x5bdd36c in the 896-byte caller. It copies input +8..+40
  to stack +0x40, sets up an empty string and uses slot 0x64ec268.
  The formatter writes through vtable 0x64bef98 slot +24 to 0x5bdbd40.
* On formatting success the caller moves the 24-byte message to stack
  +0x90. RDI receives the output pointer, ESI gets **3**, RDX the message.
  A zero first payload word leaves RCX null. Otherwise RCX gets input +16
  (pointer) and R8 gets input +24 (length), even for zero length.
  At 0x5bda9b0 rpc_err tests RCX. The caller conditionally dispatches
  through payload slot +32 after the call. This distinguishes absent data
  from a present empty slice at the native boundary.
* The formatter at **0x5bd84e0..0x5bd866a** writes "execution reverted".
  A nonzero payload word enables 0x5bd9010. Result tag 3 bypasses the
  suffix. Otherwise 0x5bd9580 produces a string, tag 1 alone invokes
  0x5bd9aa0 with "revert: ", then the format template adds ": " and
  the selected text. The existing [sysroot comparison](../RE-002-node115-thinlto-external-slots-link/linked-comparison.json)
  associates 0x5bd9aa0 with trim_start_matches. The [action display study](../RE-005-node115-action-eth-display/README.md)
  also identified the formatter slot. Here it is connected to the RPC call.

## Candidate and limits

Coordinator candidate for the caller side only, FDE 0x13c8744, 394 bytes,
101 instructions. Independent MIT [Rust](probe.rs) with rustc 1.95.0 ThinLTO.
An initial probe that made rendering non-unwinding and let LLVM specialize
the prefix produced 380 bytes. Keeping the prefix argument and allowing
rendering to unwind recovered the cleanup path. The final object differs
at 38 byte positions raw. **342/342 equal** outside 13 four-byte object
relocations (PC32, PLT32, GOTPCREL, addend -4). The log lists each field
offset, kind, role, target and any GOT resolution. All 13 destinations
are checked separately, including the three literal contents. No other
masking. The verifier decodes the shared CIE encoding and three FDE ranges,
checks instruction consumption and direct branch boundaries.

The reason types, payload layout and names model observed operations.
Decode and render are opaque ABI stand-ins. The allocator is unresolved,
the trim wrapper models a call boundary, and helper, writer, unwind,
vtable and linked-image equivalence remain open. No probe executable runs.
The formatter could belong to another crate. Its connection to rpc_err
does not identify its source tree. [Prior provenance](../RE-002-node115-private-forks-provenance/README.md)
suggests reth v2.3.0 or v2.4.1 at 150:18. The seven-line discrepancy
does not locate a patch. No exact fork commit, lockfile, feature set,
private semantic difference or original build flags established.
Next compare 0x5bd9010 and 0x5bd9580 against pinned licensed candidates.
No registry or gate changes.

## Offline replay

From the repository root with Python 3.12.3, Capstone 5.0.7 and pyelftools
0.32. The log includes the exact rustc command run in a temporary work/
directory. The three independent mutations alter the code immediate, a
formatter instruction and a masked decode displacement after authentication.

```sh
make doctor
make verify
p=research/work-items/RE-002-node115-dep-forks-reth-rpc-server-types-proof
python3 "$p/verify.py" > work/rpc-replay.log
diff -u "$p/offline.log" work/rpc-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
