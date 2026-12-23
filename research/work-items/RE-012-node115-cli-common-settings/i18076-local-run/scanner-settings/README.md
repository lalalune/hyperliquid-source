# RE-001 #18076 | Which settings let a pending run value consume a switch?

Node-runtime and delivery CLI, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 9a80e346fff9585ff7b630884e665193d85f499a. Linked ELF VAs.

## Evidence

The parent controls assumed a zero classifier local. This packet derives
that local for the initializer and two observed successful lookup writes,
and connects the same settings to lookup failure. settings.log includes
the original instructions, FDE limits, six indirect settings calls and
four signed table cells. The registry already compares the helper and
classifier bodies (node115-vendor-166abb0 and the W5 is_new_arg record).
No new byte registration or normalization.

The scanner saves R12+0x1e8 at stack +0x10 and R12 at +0x28. It passes
R12 to the classifier which forms the same offset. For selector 2, both
0x162c8b9 and 0x1631eda test bit 18 via slot 0x64e1b98 and table cell
0x46d12c. If set, the classifier keeps low byte one and the miss takes
the first diversion. If clear, selector 3 tests bit 27. When both are
clear, 0x162c956 stores zero before the tag-one branch. That supplies
the previously assumed input to the parent's double-dash path.

Selector 37 reads bit 34, also set on the exact terminator arm. Selector
38 reads bit 35, which the numeric success arm can set at 0x162cd5d.
So a miss after numeric handling needs a separate state assumption.
In contrast the known option and flag writes at 0x1631c64 and 0x1631e04
set bit 37. Neither write alone changes the four decisions. Selector
numbers and bit positions differ.

## Reproduce

From repo root on Linux x86-64, Python 3.12.3, Capstone 5.0.7 and
GNU readelf 2.42. Only the existing lookup replay and static reads run.

    p=research/work-items/RE-012-node115-cli-common-settings/i18076-local-run/scanner-settings
    mkdir -p work/i18076
    python3 -B "$p/settings.py" >work/i18076/settings.log
    cmp "$p/settings.log" work/i18076/settings.log
    (cd "$p" && sha256sum -c manifest.sha256)

## Results and limitations

Ten of ten conditional projections passed, including four individual
bit flips before and after the bit-37 write. Swapping decoded selectors
2 and 3 changes the bit-18 control. The columns describe independent
decisions if reached. A diversion need not reach the miss code.
No claim that all intervening helpers preserve initializer 0x1020700,
that local keys exist on target, or that a particular delivery policy
is required. No captured execution, Rust implementation or gate request.
Next check the Rust token predicate across the short and long boundaries.
