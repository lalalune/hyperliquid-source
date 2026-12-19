# RE-001 / #3906 — Which caller field reaches the EVM store capture?

Foundation, ec4550ab81, Linux x86-64 node #115. SHA-256 in records.json.
ELF virtual addresses. RE-001-node115-foundation-lock-scopes identified
0x2502740 and registered the downstream scope. This smaller Rust probe
isolates the field selection without the Rayon implementation.

The LEA at 0x2a2d8dd loads RCX with 0x6445070. Its RELATIVE entry points
to 24 bytes at 0x44801d, evm_rpc/src/evm_store.rs. The line and column
are 155 and 37. The call at 0x2a2d8ec enters the 58-byte forwarder.
Two tracked call sites in the probe keep the input location dynamic.
The store copies the file pair to rsp+32 and the line to rsp+48. It
captures a pointer to that pair at rsp+24, clears edx and preserves RCX
for the call at 0x2502770 to 0x29b30c0.

Using column() instead of line() leaves the symbol edge and size intact
but changes byte 9 from 0x10 to 0x14. The positive probe matches 55/58
directly and 54/54 outside the call field at +49. Each byte mutation must
break comparison or redirect the call. The black-box scope models only
the ABI. No inference about the underlying lock state or payload types
is required. The consuming closure remains a separate question.

With the indexed node, Python 3.11+, Capstone 5 and Rust 1.95.0 targeting
x86_64-unknown-linux-gnu, run from the repository root

    python3 research/work-items/RE-001-i3906-evm-location/verify.py
    PYTHONPATH=tests python3 -m unittest test_evm_location_115

The verifier saves ThinLTO objects temporarily and reads the compiler
section and relocation via RE-001-node115-upper-l1map-drop-variants.
It executes neither the probe nor the node.
