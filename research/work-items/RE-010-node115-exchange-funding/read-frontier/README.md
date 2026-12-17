# RE-010 #3919 Exchange funding read frontier

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c0acc561e18ac1e25ee75cb50f9c8806c3380048. MIT projections.
From repository root with the tools recorded in offline.log

    p=research/work-items/RE-010-node115-exchange-funding/read-frontier
    bash "$p/run.sh" >work/frontier.log
    diff -u "$p/offline.log" work/frontier.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: read_rates previously returned only KeyOverflow on either
fault, discarding the successful prefix. FundingBatch::read_into now folds
each lookup before the next key check while preserving the snapshot API.
Start with a default batch. ELF VA 0x2bdfbb8 selects equal row counts.
The empty row test at 0x2bdfcb6 precedes multiplication by 10000.
The overflow and carry edges at 0x2bdfcc4 and 0x2bdfcd0 supply the same
descriptor 0x644d990 to distinct panic slots. Stop before calling them.
At the maximum valid group, index 1615 succeeds and 1616 faults, leaving
1619 map entries including three from the first row. The final row that
would replace key zero never runs. No inference about recovery or persistence.

Test results: both Cargo profiles matched all 18 cases including 4909 map
entries and ordered missing lists. Three crate tests passed per profile.
Reversing either branch faults before the first write. Changing the factor
to 10001 changes the keys. An initial mutation probe assumed a nonempty
map and raised KeyError on zero. The log now uses -1 for absent fields.

Runtime logs: [offline.log](offline.log) records selected bytes, FDEs,
slots, input hashes, raw summaries and complete comparison stream hashes.
Rows give middle group and count then fault (0 normal, 1 product, 2 sum),
fault row and index, cardinality, wrapping key sum, key zero bits, maximum
key, wrapping value bit sum and missing keys. Full sorted writes remain in
work/i3919/frontier/target. Each row has only sample zero, at (row+1)*0.001.
The outer rows request three and two keys. No exclusions or growth.
The rate call uses a separate static evaluator with the same logical row.
Map insertion is contracted at 0x2dc13a0. No binary execution, normalization,
compiled matches, registration or gate requested. Next connect this map
to the per-row settlement and reset order across internal sample nodes.
