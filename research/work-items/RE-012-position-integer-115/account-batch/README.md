# RE-012 #3921 account context to positions and milliseconds

Info API, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a49633fcabab46574de864cbdfca7d9a2bc7cf04. Independent MIT
account_batch.rs joins position_input, response_batch and tree_batch.
Previously callers manually picked both traversal and view. The same
descriptor now binds the time source and mark source for either traversal.

## Reproduce

From root on Linux x86-64, versions and digests in offline.log

    d=research/work-items/RE-012-position-integer-115/account-batch
    python3 "$d/check.py" | cmp - "$d/offline.log"
    rustfmt --edition 2021 --check src/node115-position-integer/account_batch.rs "$d/driver.rs"

Uses grouped-flat/check.py for ELF records, candidate oracle and
rustc 2021 rlibs. Only synthetic Rust drivers execute. No Cargo changes.

## Evidence

ELF VAs in offline.log, readelf FDEs and RELATIVE slots, objdump and
Capstone. In [0x2b91f90,0x2b92582) RBX holds incoming RCX. 0x2b92084
selects three dwords at descriptor +4 for nonzero byte zero, otherwise
at [descriptor +8] +96. 0x2b92240 appends this descriptor, local scratch,
incoming RDX and the original 20-byte key pointer after the nine words
(see position-input). 0x2371009 takes input +72. At 0x2c7fda8 its
first pointer selects direct marks on nonzero, grouped through +8
otherwise. Grouped lookup words and assets are pre-resolved, including
key binding. Scratch, cache and lookup side effects remain open.

0x2b92380 extracts signed year and ordinal from bits 13..31 and 4..12.
Nonpositive years advance by 400-year cycles with -146097 days
per cycle. The signed century correction, epoch subtraction and
unsigned subsecond conversion lead to signed positive clamp at
0x2b92428. The vector triple reaches +0..23 and milliseconds +104.
Calendar interpretation inferred from arithmetic. Rust uses Euclidean
division. Python uses target multiply-shifts and checks supported
years independently with datetime.

## Results and limits

1998/1998 at each of opt 0 and 3, eight mutations detected. Seven
ring heads including second lap, full leaf, null root, empty ring,
tags 0/1/255, epoch, extreme years, submillisecond edges and centuries.
1188 successes compare time, capacity, order and tree-batch's selected
row fields. 432 producer boundaries and 378 local image failures.
Image errors protect the offline snapshot and imply no native behavior
on invalid memory. Normal diagnostics, successful allocation, resolved
non-null indirect pointer for grouped mode and stable snapshots assumed.
No target execution, byte identity, masks, placement or gate. Next
resolve ten numeric lanes at +24..103 from the four helper returns.
