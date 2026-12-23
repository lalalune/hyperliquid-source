# RE-001 #18083 — Which iterator receives the first positioning call?

Storage, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and working base 51751706d485e1e87351d16dce389062f64eb9f1.
The merge-consumer packet assumed a singleton active heap. This checks
whether one input actually constructs that receiver for StepFill.

## Reproduce

From repository root, Python 3.12.3, Capstone 5.0.7 x86-64 Intel,
GNU binutils 2.42. Static only. The sibling resolve.py loader verifies
the digest, reads sections, RELATIVE slots and FDEs via readelf -WS,
-Wr and -wf and checks contiguous decoding of each selected FDE.

```sh
p=research/work-items/RE-014-memtable-iterator-step-fill-115/re001-18083-merge-construction
python3 -B "$p/build.py" | diff -u "$p/build.log" -
objdump -d --start-address=0x63f0a70 --stop-address=0x63f0a80 artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

build.log gives original ELF VAs, unmasked bytes and raw branch targets.
walk follows explicit taken (1) and fallthrough (0) choices, summarizing
calls separately. Assume entry at 0x5ed0391 with equal +0x5c0/+0x5c8
endpoints, +0x570 count 1 or 2, stable short array at +0x5b8, ordinary
ABI returns, successful distinct allocations, zero owner+0xc58, null
0x5f0b050 result and both +0xc18/+0xc20 fields equal to 2^56-1.
These are path conditions, not claims about a particular database.

The constructor at 0x5f09880 installs address point 0x64cc648.
The caller saves each return at rbp-0xfe0 and passes its address to
0x5ecf650. Starting with zero capacity, the first append allocates
eight bytes. The second allocates sixteen, writes the new pointer at
offset eight and moves the first eight bytes via memmove@plt at
0x63f0a70. The end minus start shifted by three supplies EDX at
0x5ed0639. The returned object's +0x18 call follows at 0x5ed0656.

## Implementation and comparison

One input takes 0x6174498 and returns the first pointer unchanged.
Its +0x18 resolves to 0x5f081d0 and +0x40 to StepFill at 0x5f08790.
Two inputs use the nonnull allocator and install 0x64d6340, selecting
0x617d5b0 and 0x617d820 respectively. Starting with empty storage,
0x6173a40 clears eleven qwords per wrapper. Subsequent initializers
leave the dword at +0x50 zero. 0x6174280 writes the children at stride
0x58. The little-endian 0x100 at child+0x58 makes the initial +0x10
return zero, skipping +0x50 provider dispatch for both wrappers.

## Results and limitations

Both count routes checked, seven instruction mutations rejected.
The merge starts with +0xb0 and +0xd0 zero. A one-input factory call
cannot explain the earlier merge witness here. Next check whether
positioning two wrappers can select one active child. Other factories,
exception paths, concrete input reachability and subsequent advance
are outside this comparison. No Rust build, normalization, registration
or gate requested.
