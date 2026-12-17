# RE-010 #3920 HIP-3 successful removal to Once callback

dex-registry, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
base d78020efc24620d4cae99aa9a3a46eaef767ab8c.
[Layout](../resume-layout/) bound external addresses. This replay follows
the two HIP-3 Rust functions' own object references through the table,
including both std locations and their file data. See also the separate
[Foundation build](../../RE-001-node115-foundation-build-mode/).

## Reproduce

From repository root with fresh work names, no captured execution

```sh
q=research/work-items/RE-010-node115-exchange-halt/resume-once
for i in A B; do
  python3 -B "$q/check.py" resume-once-$i >work/once-$i.log &&
    cmp "$q/offline.log" work/once-$i.log || exit 1
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence and comparison

Both builds agreed. [Log](offline.log) includes source hashes, compiler
options, versions, readelf FDE bounds and VA instructions. At offsets
174..233 exclusive in 0x2bee530, 0x54c9810 and 0x54c9950 the same 59 bytes
match after five S+A-P placements per copy using observed bindings.
RCX carries 0x63fe250. The Once body saves RCX at 0x5c87d61, reloads into
RAX at 0x5c87e40 and calls +32 at 0x5c87e44. This selects the mutable
closure 0x155fd80. The +24 shim 0x1568980 has the same unplaced code.
Swapping destinations changes the resolved table despite that equality.
Both complete bodies go from 66/78 to 78/78 after three relocations
each, no masks. Six single-field corruptions fail. Both Location
records include identical compiler path bytes to the target, at
once.rs lines 219 columns 20 and 49 respectively.

## Limits

The cell's 32 file bytes agree but the object points to String::new
where #115 uses 0x1568de0. Next test that initializer through actual
removal. No new ranges or gate requested. Retain existing shared std
attribution. No independent link placement, unwind or runtime claim.
