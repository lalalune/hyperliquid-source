# RE-010 #3920 · Does the resume dispatcher retain stake failure data?

DEX registry on Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fd5e66ec0ee4d7cf8077ec50fe0b6714735f65c2. The prior
[argument cases](../resume-arguments/) entered directly at the row check.
The new comparison fragment in src/node115-hip3-disabled-record/comparison/resume_dispatch.rs
joins the address guard, row check, actual set operation and result stores.

## Reproduce

From repository root with fresh work paths, Python, Capstone and Rust
versions in [offline.log](offline.log), no new dependencies. Only compiled
repository Rust runs. The target is parsed as data.

~~~sh
q=research/work-items/RE-010-node115-exchange-halt/resume-dispatch
for i in A B; do
  python3 -B "$q/check.py" resume-dispatch-$i >work/dispatch-$i.log &&
    cmp "$q/offline.log" work/dispatch-$i.log || exit 1
  for f in body.json compiler.hex; do cmp "$q/$f" "work/resume-dispatch-$i/$f" || exit 1; done
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence and comparison

The static interpreter starts at ELF VA 0x2c4aa24 in the dispatcher
FDE 0x2c47660..0x2c4d2e9 with R14 owner, R15 asset and RBP output.
It follows calls at 0x2c4aa37 and 0x2c4aa56 into the actual instructions
of 0x2c4fa30 and 0x2bee530. Stake at 0x2c59480 is a synthetic answer
with checked selector 4 and all address bytes. Drop at 0x44e0810 checks
0x156 and removal at 0x243fb20 checks the selected set address and key
before consuming a presence bit. The oracle assumes completed Once and
zero name capacity. The Rust build uses a real LazyLock and BTreeSet.
The two 0x1a2 checks share an error block which copies seven vectors to
output +16 and sets byte zero to 15. Success writes 14. Only two bytes
are defined by a disabled result. The rest of the copied slot preserves
the synthetic scratch fill and has no inferred field meaning.

480 cases compare all 128 output bytes, stake invocation and membership
across four assets, four flags, hit/miss, zero and four single-bit addresses
and three stake replies. Both builds agree. Five independent bit changes
alter results. See the log for instruction bytes and first witnesses.

[body.json](body.json) records the joined object's full resume FDE with
[compiler bytes](compiler.hex). Raw unequal, 308/308 after S+A-P using
observed bindings from [resume-arguments](../resume-arguments/) and GOT
slots for GOTPCREL, no masks. Removing the address use of check_4c8 in
cases.rs reproduces [311 bytes](negative.hex) and [failed placement](negative.json)
with the key in a register. Bindings do not establish dependency identity.
The dispatcher fragment has no whole-function match. No new registration
or gate. Next follow the resolver and nonzero name capacity into cleanup.
