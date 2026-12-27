"""Fresh static #115 trials for Liquidate, including error-word observations."""
from collections import Counter

from build import PRIOR, check, sha
import oracle as o


def extras():
    large = tuple(range(10000, 20001))
    auth = dict(allowed=(9, 11, 13, 15), owners=((11, 9), (13, 9), (15, 9)))
    yield o.Case("carry_2", rows=((11, (7,)), (13, large)), **auth)
    yield o.Case("carry_3", rows=((11, (6,)), (13, ()), (15, large)), **auth)
    yield o.Case("spot_carry", rows=((11, (1, 5, 10001)),), **auth)
    yield o.Case("spot_first", rows=((11, (10001,)),), **auth)
    yield o.Case("spot_after_group", rows=((11, (1, 5)), (13, (10001,))), **auth)


def carried(m, mode):
    """The extra error word is recorded separately from the defined outcome."""
    value = o.scalar(m, o.REPLY+24)
    if m.case.name.startswith("carry_"):
        # These small outer inputs have a one-node tree or a ring. The address
        # designates the previous row's set, even with an empty previous set.
        i = len(m.case.rows)-2
        p = o.scalar(m, o.REQUEST+8)
        if mode == "tree":
            off = 8+24*i
        else:
            cap = o.scalar(m, o.REQUEST)
            head = o.scalar(m, o.REQUEST+16)
            off = 24+48*((head+i) % cap)
        check(value == p+off, "previous set address")
        return dict(previous_row=i, offset_from_input_storage=off)
    if m.case.name == "spot_first":
        # Neither the first iteration nor a fresh set defines a previous id.
        # This observable word varies by build and has no asserted meaning.
        return dict(uninterpreted_word_in_synthetic_memory=hex(value))
    check(value == 5, "previous normalized id")
    return dict(previous_asset=value)


def exercise(base, image, memory):
    m = o.Machine(memory)
    inputs, totals, expected = o.exercise(m)
    check(inputs == (PRIOR/"vectors.tsv").read_text(), "prior target vectors")
    check(len(expected) == 75 and len(inputs.splitlines()) == 340, "baseline case count")
    check(m.visited.keys() == m.real, "interpreter helper coverage")
    controls = base.changed_target(image, memory, expected)
    details = []
    huge = ",".join(map(str, range(10000, 20001)))
    rows = []
    for case in extras():
        for mode in ("tree", "ring", "wrap"):
            for route in o.ROUTES:
                outcome = o.run(m, case, route, mode, mode)
                want = "158" if case.name.startswith("carry_") else "174"
                check(outcome[0] == want and outcome == expected.setdefault(case.name, outcome),
                      "extra case outcome")
                entry = carried(m, mode)
                details.append(dict(case=case.name, layout=mode, route=route,
                                    steps=m.steps, allocations=m.allocations, **entry))
            rows.append(o.vector(case, mode, mode, outcome).replace(huge, "10000..20001"))
    vectors = inputs + "\n".join(rows) + "\n"
    for route, values in totals.items():
        check(values["runs"] == 339, "baseline runs")
    check(len(rows) == 15 and len(details) == 45 and len(controls) == 16, "extra runs and changes")
    print("1062 static #115 handler trials from 354 inputs across 3 routes")
    print("16 interpreted mutations rejected and 45 additional error words inspected")
    stats = dict(prior_vectors_sha256=sha(inputs.encode()), vectors_sha256=sha(vectors.encode()),
                 baseline=totals, extra=details, controls=controls, cases=len(expected),
                 outcomes=Counter(line.split("\t")[12] for line in vectors.splitlines()[1:]),
                 calls={hex(a): n for a, n in m.visited.items()})
    return m, vectors, stats
