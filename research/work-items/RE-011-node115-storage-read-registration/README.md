# RE-011: node #115 `eth_getStorageAt` registration handoff

- Component: `evm-rpc`; bounded follow-up to the open registration-edge question in [`RE-011-storage-read-115`](../RE-011-storage-read-115/README.md).
- Target: Linux x86-64 node #115, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: `2da45cb0a761cff6b478e40421699857d87a94df`.
- Claim: static observations of one method-name-to-registration-handoff path and the callback pointers in its descriptor. The method name does not establish the public request's runtime dispatch by itself.
- No component gate is requested or advanced.

## Result

At `0x2a06269` in the RPC method-builder FDE, the node forms a pointer to the 16 bytes `eth_getStorageAt` at `.rodata` VA `0x450c50`. The same instruction sequence sets `rcx=16` and calls `0x2cff6a0`. This is a direct builder-to-constructor edge with the method literal and byte length in the call arguments.

The constructor allocates a 24-byte object and stores the address `0x6450728` in its descriptor field. The static 48-byte table at `0x6450728` contains relative pointer slots at `0x6450748` and `0x6450750`; both resolve to the storage-read adapter FDE start `0x2d018b0`. The constructor then calls indirectly through slot `0x64e2198`, whose `R_X86_64_RELATIVE` relocation resolves to `0x2f1bce0`. Its call arguments include the method-name holder and the descriptor object. The selected static handoff therefore binds this method's registration input to a descriptor carrying the adapter callback.

The previous storage-read packet independently traces `0x2d018b0` through parameter and slot handling to the selected storage lookup and response handoff. The current packet joins the method literal, constructor, descriptor relocations and callback address; it does not reconstruct the entire registration table or a request execution.

## Evidence and reproduction

`records.json` retains the target identity, exact `.text` FDE extents for the method builder, constructor, adapter and indirect target, instruction-byte witnesses, the method literal and four relative relocations. `verify.py` reparses the target ELF, checks those FDE extents and exact bytes, resolves the two relative calls and descriptor pointers, and rejects three local corruption controls. It does not execute the captured binary.

From the repository root, after pinned submodules have been initialized:

```sh
make doctor
make verify
make index
make fde-index
python3 research/work-items/RE-011-node115-storage-read-registration/verify.py --self-test
python3 -m unittest tests/test_node115_storage_read_registration.py -v
make test
make catalogue-check
make reproduce
```

`make doctor` should report `analysis_ready=true`; `exact_rebuild_ready=false` remains a repository-wide limitation. The `records.json` target SHA-256 is the input authority for the packet.

## Limits

This is an ELF-coordinate static trace. `0x2f1bce0` is identified only as the relocation target receiving the registration handoff; its complete map insertion and success semantics are not claimed. The packet does not prove that a live request reaches the callback, recover all parser or block-selector behavior, identify original Rust source types, establish storage persistence, or close the EVM-RPC component. Captured code was not executed or emulated.

The concrete next question is whether the subsequent route lookup retrieves this exact descriptor for the supplied method bytes across success, duplicate and not-found paths.
