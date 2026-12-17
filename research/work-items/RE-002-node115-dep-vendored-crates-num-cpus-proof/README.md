# RE-002 #3929 num_cpus getter and Once adapter on node #115

Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base `b4817022ae0737c414368847ad8a44fc441a6828`. Static offline analysis only.

## Result for integration

The coordinator can consider **[0x5ba9aa0,0x5ba9ab2)**, 18 bytes, for registration.
The CPU quota packet already identifies this adapter. The new evidence is a
complete public-source object comparison and the connection to both slots
of the getter's Once vtable. The base byte catalogue has no covering window
here. Its existing getter and initializer windows remain separate.
No registrations or gates changed.

The getter at 0x5ba9dc0 reproduces overflow census record 165, including its
object digest and all 11 relocation records. Of 312 bytes, 268 lie outside
the fields and 33 differ raw. The replay encodes PC32 and GOTPCREL from
explicit linked addresses and instruction ends, checking every byte.
The two GLOB_DAT names agree with the object. The cache references converge
on one BSS word and the Once references on a word initialized to 3.
The relative targets of the two internal GOT calls are observed. Their names
are inferred from the object and their implementations remain unchecked.

At 0x64bccc8 the null drop entry, size 8 and alignment 8 agree. The object's
absolute relocations at +24 and +32 select a FnOnce shim and closure.
The target RELATIVE addends select the adapter and 0x5ba8150 respectively.
The shim's sole PLT32 field at +12 has addend -4 and targets that same
closure in the object. Resolving it from the second vtable entry reproduces
the direct call at 0x5ba9aab and all 18 bytes with zero masks. Flipping
the low displacement bit after extracting the actual adapter fails this check.
Linked addresses are comparison inputs. These results do not predict layout.

## Caller boundary

The only .rela.dyn RELATIVE slot for the getter is 0x64e1a90.
A .text scan for FF 15 and FF 25 RIP-relative references finds three calls.
The verifier checks instruction boundaries from the enclosing FDE starts
and reads the linked FDE PC ranges against the index. It checks local branch
edges and consumers, without claiming global reachability or indirect-call
completeness.

* At 0x161a023 and 0x161a2f3 zero selects the num_threads assertion text.
  Nonzero is stored at stack offset 0x30.
* At 0x5cd628d the catalogue's threadpool Builder::build calls the getter
  when the tag differs from 1. Tag 1 takes the explicit word at RBX+8.
  Both routes join at 0x5cd6296 with R12 feeding stack offset 0xf0.
  There is no equivalent zero guard on that segment.

## Source limits and replay

The vendor inventory reports src/linux.rs with no version. Build provenance
offset 0x44afae lands inside the single full path at 0x44af91. Both location
records agree with the rebuilt file at line 45 column 17 and line 114 column
10. The build deliberately remaps the path. The Linux file hash agrees with
RE-002-cpu-quota-115/sources.json. Public num_cpus 1.17.0 and libc 0.2.189
are replay pins only. No unique version, absence of a local fork, private
build graph or original flags follow. In particular this single-object
initializer is 5,892 bytes against 6,466. It does not reproduce the separate
ThinLTO result node115-w2-thinlto-5ba8150. The cause remains open.

From the repository root with Python 3.12, indexed FDEs, the logged tool
versions and the two logged crates.io archives in the default Cargo cache,
run the following. The script extracts hash-checked archives into work/
and invokes rustc directly, without running build scripts or target code.
No upstream source or object is redistributed.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-num-cpus-proof
python3 "$p/verify.py" > work/num-cpus-replay.log
diff -u "$p/offline.log" work/num-cpus-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
