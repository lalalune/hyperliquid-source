# Cgroup v2 cpu.max text to effective CPU quota

RE-002 foundation. Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. The [CPU quota packet](../RE-002-cpu-quota-115/CONTRACT.md) begins its Rust projection with two parsed integers. Its v2 text grammar was open. The [v1 packet](../RE-002-node115-cgroup-v1-integer/EVIDENCE.md) handles two separate files and trims each file. This result binds the single v2 file to the existing quota arithmetic and cache publication.

At 0x5ba914c..0x5ba9167 the initializer requests the seven-byte name `cpu.max`. After a successful read, delimiter byte 10 is passed to the search routine at 0x5ba92ec. A terminating LF and an immediately preceding CR are removed. An unterminated last line takes the alternate path. The search is then initialized with byte 32; the two calls at 0x5ba93e1 and 0x5ba9533 select the first and second fields. Empty fields fail and the scanner does not skip runs of whitespace. The remaining fields and later lines do not participate. Each numeric parser permits a leading plus and checks ASCII decimal digits, using checked multiply/add once the digit count reaches 17. On success R12 holds quota and R15 holds period. Period zero bypasses the numeric stage. Otherwise 0x5ba97f0..0x5ba9800 transfers the period to RDX and jumps to 0x5ba91d2, the previously verified floating-point division and rounding. The word `max` fails unsigned decoding and leaves the cache alone.

The new function accepts successfully read UTF-8 text; callers retain control over filesystem access, cgroup discovery and affinity acquisition. For example, `250000 100000` stages three logical CPUs before applying the affinity limit. A zero quota stages zero but the existing publication function suppresses the write. The previous numeric crate and its recorded implementation hashes are unchanged.

Run from the root with Python, Capstone 5.0.7 and Rust 1.95:

```sh
python3 -B research/work-items/RE-002-cgroup-v2-cpu-max-text/verify.py
cargo test --locked --offline --manifest-path src/node115-base/Cargo.toml --test cgroup_v2
python3 -B research/work-items/RE-002-cgroup-v2-cpu-max-text/compare_source.py
```

The source comparison uses the separately pinned public num_cpus Linux source already archived by [the earlier packet](../RE-002-cpu-quota-115/sources.json). It compiles the original first-line reader, numeric selection and filesystem read in a temporary host program, feeds it scratch files and compares the result against the integrated Rust crate. Only the public reference and the new source run. [Recorded results](offline-log.txt).
