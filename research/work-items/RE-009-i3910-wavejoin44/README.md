# RE-009 #3910 · Both descriptor operands in five checkpoint maps

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [key](../RE-009-i3910-wavetype43/) and [value](../RE-009-i3910-wavepeer43/)
forecasts each leave the other operand open in five of the same ABCI visitors.
Neither partial placement gives the complete function. All five have a
951-byte extent. Combining the ten assignments raises the raw total from
4,715 to 4,755, without a mask. Other placements in the two comparisons
do not share functions with one another. No data, ownership or gate changes.

[The replay](verify.py) first requires identical [prior
rows](../RE-009-i3910-raywave42/) and precisely two PC32 fields per row.
Each assignment supplies a descriptor address D. For a field at virtual
address P the compiler supplies addend −4 and the word is D − 4 − P.
All five complete candidates are materialized before opening the target.
Comparison then rechecks each extent, target digest, alternative partial
build and residual mask. Swapping each pair of descriptors, changing each
target by one bit and omitting either forecast all produce differences.
See the [full comparisons](comparison.json) and [offline log](replay.log).

This joins predictions already evaluated in both studies. It is a
retrospective consistency check. The key-type and use-order assumptions,
the limitations on map names and the two earlier readings of Locus
assignments in the key study still apply. The reserve and stream corrections
in the value study do not occur here. The comparison concerns these
functions only. It does not prove type uniqueness or a complete link.

From the repository root with the verified artifact and Capstone installed,
run the original predictors and this comparison.

```sh
p=research/work-items/RE-009-i3910
bash "$p-wavetype43/replay.sh"
bash "$p-wavepeer43/replay.sh"
(cd "$p-wavejoin44" && shasum -a 256 -c MANIFEST.sha256)
shasum -a 256 -c "$p-wavejoin44/INPUTS.sha256"
python3 -B "$p-wavejoin44/verify.py"
```
