"""MIT. Partition the sorted union using the observed sibling policy."""
def repair(tree, source, limit, depth=0):
    start = 0
    for _, parent in tree.levels[depth+1]:
        end = start + len(parent) + 1
        group = tree.levels[depth][start:end]
        for slot, (_, rows) in enumerate(group):
            if rows is not source:
                continue
            cut = max(0, slot - 1)
            left, right = [keys for _, keys in group[cut:cut+2]]
            ordered = sorted(left + right + [parent[cut]], key=tree.key)
            if len(ordered) < limit:
                del parent[cut]
                del tree.levels[depth][start+cut+1]
                left[:] = ordered
                if not parent:
                    assert depth+2 == len(tree.levels)
                    tree.levels.pop()
                    return 'contract'
                if len(parent) < 5 and len(tree.levels) > depth+2:
                    return repair(tree, parent, limit, depth+1)
                direction = 'merge-left' if slot else 'merge-right'
                return 'branch-'+direction if depth else direction
            pivot = len(ordered) - 6 if slot else 5
            left[:], parent[cut], right[:] = ordered[:pivot], ordered[pivot], ordered[pivot+1:]
            direction = 'left' if slot else 'right'
            return 'branch-'+direction if depth else direction
        start = end
    raise AssertionError('missing parent')
