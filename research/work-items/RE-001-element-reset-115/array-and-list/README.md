# RE-001 #3906 · Non-embedded strings and list termination in element reset

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [complete disassembly](../function_0x5f54ee0.txt) distinguishes two
different guards. At 0x5f54f58 the buffer is compared with the element's
own inline address. Equality skips the capacity load. Every other pointer
takes the load at 0x5f54f61, forms capacity plus one and calls sized
delete at 0x5f54f6d. The same sequence occurs for the calls at 0x5f5500e,
0x5f55031, 0x5f5504b, 0x5f55070, 0x5f550b5 and 0x5f550d7.

Under the parent's allocator contract a null delete frees no buffer.
The returned deletion list records effective releases. The call still
consumes the capacity. An invalid capacity is rejected by the model's
existing preflight. No native rejection of a Python value is inferred.

The list walk uses an actual null test after loading the head at +0xa8
(0x5f54f7e) and after loading the successor at node +0x10 (0x5f54f96).
The latter load follows the child call and precedes the 48-byte delete.
Both empty and nonempty paths reach the header reset.

[Before](before.log) records the behavior at 7c4ed0f265. Zero links
caused a subscript error and a non-embedded field with malformed capacity
went unchecked. [After](offline.log) exercises None, zero and 2^64, all
seven non-embedded capacity sites, the embedded bypass, effective frees,
child calls and the final header. The original verifier rechecks the
target digest, function disassembly and tests. Allocation internals and
the recursive child implementation remain open.

```sh
python3 -B tests/test_element_reset_115.py
python3 -B research/work-items/RE-001-element-reset-115/verify.py
```
