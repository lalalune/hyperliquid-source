"""Post-placement checks and discovery. These observations never supply solver output."""
from bisect import bisect_left
from collections import Counter

from constraints import Interval, aligned
from disjoint import L
from scope import require, sha
import rejects
import unwind_compare_115 as elf


def extreme(window, observations, reverse):
    """Independent first-fit and last-fit test. Uses no path counts or blocked-state lists."""
    positions = []
    indexes = range(len(window.tables))
    limit = 0
    if reverse:
        indexes = reversed(indexes)
        limit = window.width
    for i in indexes:
        table = window.tables[i]
        if reverse:
            candidates = range(limit - aligned(table), -1, -4)
        else:
            candidates = range(limit, window.width - aligned(table) + 1, 4)
        for p in candidates:
            if all(table[q - p] == v for q, v in observations.items() if p <= q < p + len(table)):
                positions.append(p)
                limit = p if reverse else p + aligned(table)
                break
        else:
            raise ValueError("no ordered fit")
    return positions[::-1] if reverse else positions


def discover(image, result, strict, relaxed, controls):
    """Reproduce both probe lists after placement. No selected LSDA is read here."""
    records, _, _, intervals, _ = result
    owners = sorted(va for va, section in records if section == L)
    extras, total = [], Counter()
    for _, _, first, last, count, low, high, slack, bound, _ in intervals:
        i = bisect_left(owners, int(first, 16))
        run = owners[i:i + count]
        require(hex(run[0]) == first and hex(run[-1]) == last, "LSDA owner order")
        low, high = int(low, 16), int(high, 16)
        base = image._offset(L, low)
        table_data = [records[a, L] for a in run]
        window = Interval(high - low, [raw for _, raw, _ in table_data])
        offsets = [at - low for at, _, _ in table_data]
        cuts = [(p, p + aligned(raw)) for p, (_, raw, _) in zip(offsets, table_data)]
        require(window.slack == slack and window.bound == bound, "interval arithmetic")
        semantic, all_outside = {}, {}
        p = 0
        for end, after in cuts + [(window.width, window.width)]:
            while p < end:
                # Decode only the surrounding records to distinguish actual
                # table bytes from outside alignment. The solver does neither.
                extra = elf.parse_lsda(image.data, base + p, base + end, lambda *_: None)
                size = len(extra["raw"])
                next_pos = p + aligned(extra["raw"])
                require(size > 0 and next_pos <= end, "unexpected outside table length")
                raw = image.data[base + p:base + p + size]
                semantic.update((q, image.data[base + q]) for q in range(p, p + size))
                all_outside.update((q, image.data[base + q]) for q in range(p, next_pos))
                extras.append((first, hex(low + p), size, next_pos - p, sha(raw)))
                total["outside_semantic"] += size
                total["outside_alignment"] += next_pos - p - size
                p = next_pos
            require(p == end, "gap alignment")
            p = after
        require(len(all_outside) == 4 * slack, "outside accounting")
        for label, pool, plan in (("semantic", semantic, strict), ("relaxed", all_outside, relaxed)):
            choice = window.certificate(pool)
            require(sorted(choice) == plan.get(run[0], []), "different probe selection")
            require(extreme(window, choice, False) == offsets == extreme(window, choice, True),
                    "ambiguous independent ordered fit")
            controls[label + "_unique_extremes"] += 1
            for q in choice:
                removed = dict(choice)
                del removed[q]
                require(extreme(window, removed, False) != extreme(window, removed, True),
                        "alternate fit did not survive witness deletion")
                controls[label + "_deletion_extremes"] += 1
            if label == "relaxed":
                total["relaxed_padding_probes"] += len(set(choice) - set(semantic))

        # A contradictory byte in a zero-slack interval and insufficient
        # room must each fail, even if all other locations are unconstrained.
        if slack:
            rejects.reject(controls, "ambiguous_without_probes", window.unique, {})
            total["variable_runs"] += 1
            total["variable_owners"] += count
        else:
            rejects.reject(controls, "wrong_forced_byte", window.unique, {0: window.tables[0][0] ^ 1})
            rejects.reject(controls, "short_interval", Interval, high - low - 4, window.tables)
        rejects.reject(controls, "misaligned_interval", Interval, high - low + 1, window.tables)
        rejects.reject(controls, "invalid_probe_offset", window.unique, {window.width: 0})
    total["outside_tables"] = len(extras)
    return extras, total


def overlaps(records):
    """Only after prediction, compare the exact grouped bytes of three concurrent registrations."""
    import archives
    from scope import WI
    sources = [
        ("w1", "lsda", 0x1767b0, 494957, (37,)),
        ("w1", "lsda", 0x17f458, 495971, (20, 20)),
        ("w2", "fde", 0x1057598, 169380, (60, 60)),
    ]
    indexed = {pos: raw for pos, raw, _ in records.values()}
    report = []
    for wave, kind, start, off, sizes in sources:
        filename = "data.bin" if wave == "w1" else "fde.bin"
        rel = f"RE-003-node115-elf-data-core-dec24-{wave}/{filename}"
        actual = archives.read(WI / rel)[off:off + sum(sizes)]
        candidate = bytearray()
        for size in sizes:
            raw = indexed[start + len(candidate)]
            require(len(raw) == size, "concurrent coverage boundary")
            candidate.extend(raw)
        require(candidate == actual, "concurrent coverage mismatch")
        report.append((f"elf-data-core-dec24-{wave}-{kind}-{start:x}", hex(start), "+".join(map(str, sizes)),
                       len(actual), rel, off, sha(candidate), sha(actual)))
    return report
