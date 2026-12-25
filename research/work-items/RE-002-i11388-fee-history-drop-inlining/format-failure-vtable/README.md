# RE-002 #11388 fee-history formatting failure vtable

evm-rpc / foundation, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7437a9d5b561b0bd822e3c3a51639c38c1de95c4. MIT.

## Reproduce

From repository root with work/ present

```sh
p=research/work-items/RE-002-i11388-fee-history-drop-inlining/format-failure-vtable
python3 "$p/replay.py" >work/writer.log && cmp work/writer.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The replay uses error-dispatch's ELF reader. Versions and original ELF VA
records are in offline.log. It runs only an independent test and builds
writer.rs twice with rustc +1.95.0 --edition=2021 -O --crate-type=lib
--emit=obj. No Cargo dependencies. The test substitutes --test for
the library and object flags.

## Evidence

poll-error-result followed AL zero. At 0x5bdbfa4 nonzero AL after
the indirect call to 0x5bd7df0 branches to 0x5bdcc90. The arguments
to 0x1680c30 include 55 bytes at 0x941cc0, stack+7, the table
0x64befe0 and alloc/src/string.rs location 2916 column 14. A normal
return would reach UD2. Table header words (0,0,1) and the relocated
method at +24 are consistent with Debug for a zero-sized formatting
error. This identifies a concrete use of the function catalogued as
node115-alt-dupkey-w1-5bdbc10 under another source label. It does
not establish unique source provenance or disprove shared code.

## Implementation and comparison

writer.rs models only the leading dynamic writer, forwarding the literal
and propagating rejection. Both success and failure were tested against
Rust's Debug text. A direct Debug forwarding probe yielded a different
21-byte wrapper calling Formatter::write_str, so the measured candidate
uses the observed writer interface explicitly. The two object builds
agree. Full FDE 0xfd9808 covers [0x5bdbc10,0x5bdbc29). Raw 21/25,
one R_X86_64_PC32 at +14, addend -4. Resolving against the verified
five bytes at 0x941c94 gives 25/25 with no other masking. Changed
dispatch slot, literal, destination and extent all rejected.

## Results and limitations

One relocation-qualified body already counted, no new registration
or gate. Excludes concrete writer implementations, panic internals,
full Formatter layout and reachability with a real String. Next
compare landing pads for unwinds from either call.
