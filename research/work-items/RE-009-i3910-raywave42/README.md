# RE-009 #3910 · Checkpoint visitor operands across two Exchange launchers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The bounded input is the 58 ABCI-owned, wave-2-normalized slot and
child functions in [previous.json](previous.json) at
`6c8e49ef0dc774a5656a14251c907e4bd627f446`. The original IDs,
ownership, bounds and full prior-candidate chains survive in the proposal.
This is a static comparison of existing dependencies of the Storage
checkpoint traversal. It adds no windows and no data or unwind claims.

## Result

[Two fresh Rust builds](compiler.log) reproduced 43 selected models.
With all 58 bodies withheld, [the frozen forecast](forecast.json) issued
243 predictions for the 284 open operands. All 243 matched. There are 25
raw-equal functions and 33 with 41 four-byte operands still masked.
The predecessor had 1,136 masked bytes. The proposal retains 164.
The raw improvement is 948 bytes because 24 of the newly placed bytes
already agreed. [Full comparisons](comparison.json) include every
remaining displacement, observed target, byte difference and frame.

| Family | Functions | Bytes | Rust equal | Prior equal | New equal | Open before | Open after | Fully equal |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Maps | 27 | 25,695 | 23,987 | 25,175 | 25,603 | 135 | 23 | 10 |
| Lists and indices | 14 | 8,559 | 7,840 | 8,299 | 8,519 | 65 | 10 | 5 |
| Ordered sets and deques | 11 | 10,094 | 9,527 | 9,855 | 10,082 | 60 | 3 | 8 |
| Enums | 4 | 905 | 811 | 835 | 893 | 18 | 3 | 2 |
| Single fields | 2 | 262 | 231 | 239 | 254 | 6 | 2 | 0 |
| **All** | **58** | **45,515** | **42,396** | **44,403** | **45,351** | **284** | **41** | **25** |

## Evidence and assumptions

1. [Compiler extraction](compiler.py) obtains each entire selected
   STT_FUNC, its generated RELAs and exception records from x86-64 ET_REL.
   [project.py](project.py) separately projects just the historical
   compiler models for peer discovery. The compiler model numbers, leaf
   widths, layout choices and open offsets come from earlier work. Several
   type layouts were chosen in that work using native descriptor sizes.
   The test is conditional on these models. It does not predict the type
   layout from scratch. Neither the previous linked bytes nor original
   measured edges are supplied to the forecast.
2. [hidden.py](hidden.py) authenticates the whole artifact, then skips
   the 58 text spans through the next 16-byte boundary. It reads the
   external frame index and excludes every subject FDE before reading
   length words of other FDEs. It never reads an exception table. Both
   zero and CC fills produce exactly the same output. [Population
   discovery](population.py) compares full exterior FDEs to compiler
   models, then validates incoming RELRO method pairs at +24/+32,
   sizes, alignments and drops. There are 413 compatible exterior
   visitors and 22 group helpers. Native code is never run.
3. [Peer selection](peers.py) assigns 87 grow, scalar, drop and group-of-three
   field operations using stable compiler roles. Two generic shape pairs
   take different scalar GOT slots, so shape words do not establish the
   unsigned container-length and enum-discriminant slots. A further 98
   operands use a shared incoming constructor. Three operands of
   0x4511e20 use the disjoint shape relation through the same static
   tag slices and helper. Disjoint leave-one-out checks
   give 382 correct and 66 abstentions. The B-tree panic locations are
   also checked against source path, line and column.
4. [Leaf constraints](leaves.py) use maximal adjacent 40-byte descriptor
   runs witnessed by exterior carriers of the same length descriptor or
   inline constructor family. An additional contiguous equal-arity
   constructor/visitor island connects the small deque and vector peers.
   The owner's row cleanup path distinguishes an element destructor from
   deallocation alone, with 172 external checks. The extra peer holdout
   tests this stage conditional on cohort identity. With 188 exterior
   carriers removed one at a time, 116 cases yield 122 correct predictions,
   69 are ambiguous and three lack a separate run witness.
5. The retention hypothesis is that a surviving table has a static code
   reference or a dynamic relocation addend. The scanner checks direct
   calls, jumps and RIP-relative addresses from indexed FDEs at decoded
   instruction boundaries. Of 2,662 table-shaped records, 47 lose all
   such incoming addresses after omission. The model requires a distinct
   field witness for each, and permits repeated use of a table. Removing
   an edge and searching for a complete alternative assignment forces 29
   fields. Disjoint destructor callees and inner allocation strides
   distinguish nine more. The hypothesis is conditional on this image
   and scan. All 47 recovered at least one measured reference on reveal.
   The checks do not prove a general linker retention theorem. In fact,
   the fresh Rust maps object has descriptor section indices out of
   first-use order. Neither code order nor a majority resolves a tie.
6. [The paired launchers](twin.py) at 0x2b7f5b0 and 0x54423c0 each load
   45 tables for the same record inputs. Their RDI capture displacements,
   relative 40-byte table positions and layouts agree. Follow paired
   exterior wrappers only with equal full instructions after masking
   call, jump and RIP address fields. Eighteen subjects have a disjoint
   companion matching the exact subject compiler template. The second
   traversal selects the address set variants for slots 7 and 44, and
   two distinct nested markers separate two 104-byte element types.
   It witnesses 23 leaf choices including ten corroborations. Requiring
   distinct key and length identities separates the two physically
   different scalar tables of the eight-byte-key map.
7. [The child probes](bridge.py) add the 20+21 map and 16/32/16 field
   aggregate to independently authored Rust families. [Wrapper
   analysis](wrappers.py) finds external cleanup strides 41, 48 and 56.
   The middle case has a 32-byte map at +16. Requiring a full typed
   child, a three-child helper, no remaining incoming edge, no dynamic
   binding and the right owner layout predicts 0x3c56090, 0x364d040
   and 0x3c605b0. The stream visitor was also documented independently
   in RE-009-node115-abci-stream-visitor. Its known constructor address
   was encountered during background review and is deliberately excluded.
   There is no new coverage claim for any child used as a witness.

The retained 41 fields are 37 descriptor addresses, two local constructors
and a distant visit/constructor pair. All observed destinations occur
among the retained choices. For 25 descriptor cells, **all choices reach
0x141b9b0 and 0x141a020** through zero or more jump thunks. This narrows
the effective methods without assigning an arbitrary descriptor address.
Resolving descriptor identity, concrete source types, full launch
reachability under errors or cancellation, whole-program linking and
runtime checkpoint equivalence remains open.

## Replay

From repository root with Python 3.12, pyelftools 0.33 and Capstone 5.0.7,
run the following. [Inputs](INPUTS.sha256) bind the immutable model files,
dependency scripts and the one node artifact. No live registry is an input.

```bash
p=research/work-items/RE-009-i3910-raywave42
bash "$p/replay.sh"
```

Pass a proposal filename to replay.sh to compare the generated sidecar.
Alternatively, generate a private one with the following command.

```bash
python3 -B "$p/verify.py" --proposal work/raywave42-replacements.json
```

The independent compiler replay requires Linux x86-64 with rustc 1.95.0
already installed. Use fresh output directories.

```bash
d=$(mktemp -d)
for pass in first second; do
    nice -n 17 bash "$p/build.sh" "$d/$pass"
done
python3 -B "$p/project.py" "$d/models.json" --builds "$d/first" "$d/second"
nice -n 17 bash "$p/bridge.sh" "$d/bridge"
```

[The verifier](verify.py) seals the forecast and exterior records before
opening the comparison stage. It links every compiler model with its
existing 502 wave-2 records and the new forecast, applying S + A − P
with GOT slot addresses for type 9. It opens #115 after preparing all
58 candidate bodies. All original FDE bounds and 313 LSDA call-site
records agree. In the repository unwind comparison, 52 records agree
fully and six differ solely by four LLVM DW_CFA_nop padding bytes. The
six starts are 0x2d51e50, 0x2d53890, 0x2d556a0, 0x3c4ff00, 0x3c589e0
and 0x3d37a50. The CIE personality pointer and LSDA pointer are compared
by resolved content. No absolute unwind placement is claimed.

[Negative controls](controls.py) check overlapping reads, inconsistent
pair layouts, corrupted operands, non-unique assignments, deleted bindings,
all 45,351 unmasked bytes individually, all 7,776 bits of new fields,
and changed CIE, call-frame and LSDA records. See [offline.log](offline.log)
and the complete [exterior evidence](exterior.json). The compiler log
retains upstream warnings with the private build prefix removed.
