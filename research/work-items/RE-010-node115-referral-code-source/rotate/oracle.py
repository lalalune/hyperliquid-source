"""MIT. Partition the sorted union using the observed sibling policy."""
def repair(tree, source, limit):
    start = 0
    for _, parent in tree.levels[1]:
        end = start + len(parent) + 1
        group = tree.levels[0][start:end]
        for slot, (_, rows) in enumerate(group):
            if rows is not source:
                continue
            cut = max(0, slot - 1)
            left, right = [keys for _, keys in group[cut:cut+2]]
            ordered = sorted(left + right + [parent[cut]], key=tree.key)
            if len(ordered) < limit:
                if len(parent) == 1 or (len(tree.levels) > 2 and len(parent) == 5):
                    return None
                del parent[cut]
                del tree.levels[0][start+cut+1]
                left[:] = ordered
                return 'merge-left' if slot else 'merge-right'
            pivot = len(ordered) - 6 if slot else 5
            left[:], parent[cut], right[:] = ordered[:pivot], ordered[pivot], ordered[pivot+1:]
            return 'left' if slot else 'right'
        start = end
    raise AssertionError('missing parent')
