"""RE-004 #3913. Interpret the distribution, daily denominator and selector review cases."""
import runpy
import sys
from pathlib import Path

packets = Path("research/work-items")
tier = packets / "RE-004-node115-fee-tier-selection-115"
sys.path[:0] = ["tools", str(tier)]
import fees_credit_distribution_115 as distribution
import selection_emu as selector

history = runpy.run_path(str(tier / "exchange-history/replay.py"))
image = history["image"]
distribution.check_digest(image.blob)
credit = distribution.Image(image.blob)
instructions = distribution.decode_all(credit, distribution.Fdes(credit))
for total, recipient in [(100, 3), (1000, 2)]:
    initial = {(kind, user, 5, field): 0 for kind, field in [("L", 8), ("S", 0)] for user in (2, 3)}
    scenario = distribution.scenario(sec=total, cap_none=False, elems=((100_500, 3),), init=initial)
    result = distribution.evaluate(credit, instructions, scenario)
    print("0x3c1ae50", total, result["status"], sorted(result["cells"].items()))
    assert result["status"] == "ok" and not result["hooks"]
    assert result["cells"]["L", recipient, 5, 8] == result["cells"]["S", recipient, 5, 0] == total
    assert {k[1] for k in result["cells"]} == {0, recipient}

vip = (selector.VIP_TWO[0][:4] + (200_000, 0.9), selector.VIP_TWO[1][:4] + (100_000, 0.5))
cases = [("unsorted", (), vip, (), (), (8, 7), 0, None, [(vip[1][:4], 0., 0.5)], "selected")]
# Jan 1/2 after fills on Dec 18 and Dec 31. Map relative day 100 to Jan 1.
rows = [(0xfc76df - 13*16, 7, 0), (0xfc76df, 11, 0)]
for day, expected in [(0, 18), (1, 11)]:
    total, events = history["run"](history["jan"] + 16*day, 0, 0, [(0, "R", []), (0, "R", rows)])
    print("0x54c7cce", day, total, events)
    assert (total, events) == (expected, [])
    records = [] if day == 0 else [((0.00045, -1e-5, 0.0007, -1e-5), 0., 1.)]
    cases.append((f"rollover {day}", (), (), ((0.75, -1e-5),), (), (11, 0), total, None, records, "selected"))
for fn, (start, end, _, _) in selector.FUNCTIONS.items():
    assert image.exact_fde(start) == (start, end)
    results = selector.run_cases(image, fn, cases=cases)
    for case, (result, _) in zip(cases, results, strict=True):
        print(fn, case[0], result)
        selector.check_case(case, result)
