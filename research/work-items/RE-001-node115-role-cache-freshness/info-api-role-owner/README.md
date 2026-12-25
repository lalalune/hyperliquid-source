# RE-012 #3921 Info API role context transfer to shared storage

Component info-api, Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 94735040f1ab4e633d6d800d43a671339b670c65.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, binutils 2.42
and rustc 1.95.0. Only independent Rust fixture binaries execute.

```sh
d=research/work-items/RE-001-node115-role-cache-freshness/info-api-role-owner
bash "$d/check.sh" | cmp - "$d/offline.log"
```

## Evidence

The erase packet stopped at wrapper unwind. offline.log now records
the success stores and both paths to shared storage with ELF VAs,
bytes, range hashes, readelf FDE bounds and dynamic slot bindings.
At 0x25059ce the 40 bytes from stack +0x108 overwrite +0x14..+0x3c.
The last two 16-byte stores into the wrapper overlap by four bytes.
This places the context at +0x130, after four opaque bytes. The two
memcpy calls place the write profile first despite reverse stack
order. SETNE at 0x2505a79 canonicalizes the saved flag.

At 0x2aedbf6 and 0x2cb91e0 the wrapper at +0xcd8 is the first of
three copies into stack +0x3210. Both assemble 0x1488 bytes, prefix
two ones and copy 0x1498 bytes to the allocation. The stack staging
bases differ (+0x3e0 and +0x730). The pointer saved at +0x2f30 and
the increment suggest shared ownership. Release sites 0x2aef329 and
0x2cba2b7 conditionally pass that slot to 0x5a8bec0. This helper
passes allocation +0x140 to the same 0x15516f0 as wrapper unwind,
then +0x168 and +0x410 to 0x5a39fb0. This is a layout connection,
without claiming a complete lifetime proof across intervening code.

## Implementation and comparison

owner.rs independently constructs the aggregate with explicit inert
storage. check.py projects the decoded moves, copies and increment
on disjoint synthetic buffers, assuming successful allocation and
the two known calls. Inputs at wrapper VA 0x250597f are byte
tags for both halves of each source index, a synthetic pointer and
every saved flag. Unwritten wrapper bytes start at 0xcc. These tests
measure transport including padding, with no assumption that arbitrary
patterns form valid Rust owners. No dependencies or masks.

The initial oracle aliased the second and third fixture sources,
giving 442368 mismatches starting at index 1351432 on the first debug
run. Separating the buffers left zero differences in 2699264 output
bytes per caller per build. Swapping profiles changed 696320 bytes,
and retaining the raw flag changed 508. The log preserves output hashes
and first differing indices. No text registration or gate requested.
Allocator internals, actual padding, synchronization and helper identity
remain open. Next decode the shared destructor exception table and
compare its cleanup order to independent Rust drops.
