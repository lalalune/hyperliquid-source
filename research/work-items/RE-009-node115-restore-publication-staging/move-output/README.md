# RE-009 #3910 · Does a discard-only move prepare an output directory?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test baseline `cf33dc5d85fcd344b794b6f4ab36408e9b50d2f4`. The crate is
unchanged at `1f7beab5301eaa5a825b8b93bb3ae68945436837`, which includes
the separate restore pin fixes.

## Observations

[Selected ELF VAs, bytes and relocations](target.txt) connect the height
leaf at 0x7d2284 via 0x446873d and 0x446878f to the value writer.
0x422f532 reaches 0x15024a0, which draws a name at 0x15024cf and calls
the move helper at 0x150264b. After rendering, the move sets byte
+0x18 to zero at 0x1502e81 and calls through 0x64e0a20.

The runner reads this byte at 0x1535fe9. Before testing it, the runner
draws another name through the same slot 0x64e0978, formats
`shell_rs_out/{}` (0x446bb2), selects a staging path at 0x153604c and
passes its pointer and length to 0x15020f0 at 0x1536072. A nonzero result
survives cleanup in r14 and returns at 0x15360c8. Only success reaches
command processing, including the tag test at 0x153611b and the ordinary
zero-tag redirect to /dev/null (0x44e478).

## Interpretation and scope

The [existing staging analysis](../README.md) establishes that after two
failed preparations the path selector returns the primary. The runner
therefore needs the final parent check even for a move discarding output.
The [directory copy analysis](../../RE-009-node115-restore-directory-copy/README.md)
already describes that runner. This change applies its precondition to
the actual height and marker publication path in `src/node115-db/src/db_home/publish.rs`.
Failure leaves the staged file and old height intact. The restore caller
disposes of a height error at 0x446879f.

## Reproduction

From the repository root after `make index fde-index`, run the following
with GNU binutils 2.42. The extract trims symbol annotations and trailing
spaces. FDEs delimit inspection only. No captured code runs.

```bash
b=artifacts/node/115/hl-node
sha256sum "$b"
objdump --version | head -1
grep -E '^0x(44681e0|422f320|15024a0|1502da0|1535fd0|1502f90|1501360|15020f0)\s' work/index/node-115-fde.tsv
readelf -Wr "$b" | grep -E '^0+6(48b880|4df6e8|4e(0028|0978|09e8|09f0|0a00|0a20)) '
for pair in 7d2284:7d2298 446bb2:446bc2 44e478:44e48f; do
  objdump -s --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$b" | grep '^ '
done
for pair in 44681e0:4468b62 422f320:422f662 15024a0:15026d1 1502da0:1502f82 1535fd0:153661e; do
  objdump -dw -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$b" |
    sed 's/ <.*//' | grep -E '^ (44687(3d|8f|94|97|9f)|422f5(10|32)|1502(4cf|52e|64b|e49|e81|e89|e91)|1535f..|15360[0-c].|15361(1b|1e|90)|1536292):'
done
```

[Offline results](offline.txt) preserve test output from the first
`running` line, tool versions, lock hash, commands and crate totals.
Use the patched `src/node115-db/tests/file_publication.rs` in all three
runs. In a disposable checkout substitute the baseline `publish.rs`
for the first run. For the negative control replace only
`ensure_dirs(Path::new(&output))?;` with `let _ = output;` in the patched
file. Restore the patch for the final run.

The fixture uses local cp and an injected move callback. A regular file
blocks both spellings of the output parent via Linux /../ and /tmp//../.
The baseline calls the callback once and also misassigns the next staged
name in the successful two-move test (10/12). The control fails only the
blocked-parent test (11/12). The patch passes 12/12, retaining height 8
and staged decimal 9 with zero move attempts. Related suites passed 17/17,
and the whole debug crate passed 129/129 including those suites.

The direct argv callback still assumes successful rendering. Exact random
words, shell execution and compiled identity remain open. No byte masks,
comparison credit or gate change. Next check whether renderer rejection
prevents the second draw for malformed destination text.
