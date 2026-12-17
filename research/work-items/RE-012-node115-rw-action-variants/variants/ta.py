old='''    match limits {
        L1Map::Small(rows) => {
            let index = rows.binary_search_by(|(k, _)| (*k).cmp(key)).ok()?;
            Some(&rows.get(index)?.1)
        }
        L1Map::Large(tree) => tree.get(key),
    }'''
new='''    match limits {
        L1Map::Large(tree) => tree.get(key),
        L1Map::Small(rows) => {
            let index = rows.binary_search_by(|(k, _)| (*k).cmp(key)).ok()?;
            Some(&rows.get(index)?.1)
        }
    }'''
assert old in s
s=s.replace(old,new)
