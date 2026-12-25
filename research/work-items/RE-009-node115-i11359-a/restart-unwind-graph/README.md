# RE-009 #11359 · Unwind dependencies of paired restart drops

ABCI storage, Linux x86-64 #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision bee60a7bb3093a95d84dec6ba723dce35b4c3e8c.

## Evidence

restart-drop-locations left unwind data open for all 375 visited
target pairs. frames.py requires exact replay of that graph including
the calls at ELF VAs 0x1b4600e and 0x4badfbe. It parses linked unwind
records with the repository Image reader and checks each extent against
the indexed function. offline.log lists start, FDE, CIE, LSDA addresses,
extent, personality, normalized CIE, CFA program, LSDA bytes and type
references. Zero LSDA address denotes absence. Selected call-site tuples
give relative start, size, pad offset and action.

## Implementation and comparison

Compare entire ranges and programs including padding. Zero the four-byte
personality and LSDA links and compare their resolved contents separately.
Likewise compare type referents separately from LSDA type displacements.
FDE address fields are coordinates. No new instruction masks. Retain
the sibling's direct-edge obligations including qualified source-location
pairs. Remove a pair if a required child falls out until stable.

Both 3451-byte drops at 0x18802e0 and 0x4854da0 agree on all 44 entries
and personality 0x5cad7b0. The 29-entry reader tables also agree. Both
383-byte tracker pairs agree despite different argument setup. Unwind
equality alone would accept known code mismatches. Of 375 pairs, 366
agree and nine fail extent. All 313 prior survivors remain including
32 of 45 direct pairs. Changing each nested survivor LSDA independently
loses zero, one or two direct survivors in 77, 123 and 5 trials.
The graph includes descendants of already excluded parents.
Focus controls reject changed CFA, CIE, LSDA and personality.

## Reproduce

Repository root with make fde-index populated, Python 3.12.3,
Capstone 5.0.7 and GNU readelf 2.42. Static reads only.

~~~sh
a=research/work-items/RE-009-node115-i11359-a/restart-unwind-graph
python3 -B "$a/frames.py" >work/i11359-frame-check
cmp "$a/offline.log" work/i11359-frame-check
(cd "$a" && sha256sum -c MANIFEST.sha256)
~~~

## Results and limitations

Target-to-target only. No Rust build, new window, runtime equivalence
or gate. The owner still fails recursive comparison. This does not
prove which pads run, checkpoint acceptance, certificates or later roots.
Next join each owner call to the cleanup chain at its pad.
