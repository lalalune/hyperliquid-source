# RE-001 #18076 | Can the second index append overwrite values?

Node-runtime CLI, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3d386f0c245988fb4fcdc1f8767adf216e16728d. Linked ELF VAs.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, readelf 2.42.
The optional last two commands require the after-value Rust 1.95.0
dependency cache. They compile current cli.rs and run only local tests.

    d=research/work-items/RE-012-node115-cli-common-settings/i18076-local-run
    mkdir -p work/i18076
    python3 -B "$d/index-growth/check.py" >work/i18076/index.log
    cmp "$d/index-growth/index.log" work/i18076/index.log
    (cd "$d/index-growth" && sha256sum -c manifest.sha256)
    bash "$d/after-value/tests.sh" >work/i18076/index-tests
    cmp "$d/after-value/tests.log" work/i18076/index-tests

## Evidence

entry-probe resolved the lookup result. index.log now connects both
calls at 0x16362fe and 0x1636314 to the same matcher and internal
name pair in callee-saved R14/R15/R12. The latter call passes the
index from RBX+0x240. Its entry call uses the same slot 0x64e1de8.
On occupied result and successful temporary allocation, 0x1667125
recovers the bucket end. The vacant initialization at 0x16670c3
is bypassed. Compare the value writer's initial index capacity one
and length zero at 0x1666d9b and 0x1666da9.

When full, 0x1667102 passes bucket end minus 56 through slot
0x64e1dc8. The unsigned select at 0x16603eb takes twice capacity
if at least five, otherwise four. Size and alignment are eight.
On the second append to this fresh index vector, finish_grow gets
nonzero old capacity and 32 requested bytes. The alignment tests
at 0x16605dc..0x16605eb select 0x1660605 and slot 0x64df588.
A non-null result returns tag zero. Pointer and capacity writes
land at -48 and -56. The common append reloads the pointer, writes
at eight times old length, then stores incremented length at -40.
Value capacity, pointer and length occupy -32, -24 and -16.

## Implementation and comparison

Complete FDE reads of add_index_to, grow_one and finish_grow confirm
three existing target hashes (388, 100 and 233 bytes). Three final-bit
mutations rejected. No masks, fresh source identity or registry credit.
Five sequential append projections and four growth boundaries passed,
including the first doubled size beyond the signed allocation bound.
The six cached-dependency Rust tests reproduced after-value/tests.log
exactly. No fresh Cargo lock resolution or captured execution.

## Results and limitations

make doctor and make verify passed in the batch begun at b75504380a87.
make catalogue-check failed on stale research/catalogue/byte-coverage.json.
The comparison above checks individual rows against the ELF independently.
Successful index growth preserves the value metadata assuming valid,
disjoint allocations and normal allocator behavior. No proof of final
diagnostic order, runtime table state or local extension declarations.
No gate requested. Next trace occurrence counting relative to these
writes and the repeated-option rejection branch.
