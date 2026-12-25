# RE-009 #3910 / #3927: signature and index check of a node artifact (1 FDE, 1,500 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run, and checks no signature.
- `0x50da0e0` equals compiled Rust outside the relocation fields, over its complete `.eh_frame` FDE.
  `tools/unwind_compare_115.py` gives `equal`. Tag: node-runtime, first-party.

[RE-012-i3927-node-runtime-dec24-wave34](../RE-012-i3927-node-runtime-dec24-wave34/) has this function as a stand-in: its `download`
(`0x50d96c0`) calls it. The other caller is `0x4ec71b0`. The body follows
[RE-012-i3912-signed-indexed-download](../RE-012-i3912-signed-indexed-download/), where the same checks for four other content types are
part of the download. The content types come from [RE-009-node115-indexed-artifact-typed](../RE-009-node115-indexed-artifact-typed/).

## Observed

Arguments: the upload, the chain byte and an optional expected index.

1. The uploaded JSON value is written out again and hashed with BLAKE3.
2. The hash is checked with list `a` (`0x1506e40`) and with list `b` (`0x1507680`). Failures give `invalid signatures (a)` and
   `invalid signatures (b)`.
3. A clone of the value is read as `IndexedArtifactSerde` with two fields, `hyperliquid_index` and `c`. Only content tag 5 is accepted;
   any other gives `invalid content`. The typed-reader packet found no reader for this content: it is inlined here.
4. If an index is expected and the found one differs, the error is `invalid index: {} != {}`, with the found index first.
5. The content (56 bytes) and its index are returned.

## What the bytes required

| Source form | Effect |
| --- | --- |
| The typed read is a function of another crate | the found index is stored before the first two words of the content. With the reader in the crate of the caller, in the same or another module, that one store is in another place (283 of 284 instructions) |
| The hash function is in another crate, without an inline hint | with the hint, the first hash call gets a landing pad of its own (1,502 B) |
| 8 codegen units, and other users of the JSON instances (`users.rs`) | the JSON writer `0x50a3d90` stays a call. With 16 units it is inlined (1,959 B) |

## Inferred, not established

- All names except the texts and the two field names. That content tag 5 is `NodeArtifact`, and its fields, come from the earlier packet.
- The unit count is a way to get the split of the code. It says nothing about the node's own setting.
- The two signature checks are stand-ins. Callees are not compared here; `verify.py` checks ten known addresses, that calls go to function
  starts, that referents and destinations correspond one to one, the texts, the BLAKE3 start values and the six jump table cases.

## Checks

`offline.log` is the output of `python3 verify.py --rebuild --self-test`: two offline builds, each with an empty `CARGO_HOME`, then the
controls. The lock file has no registry entry.
