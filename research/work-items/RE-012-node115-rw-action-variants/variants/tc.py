old='''            let index = rows.binary_search_by(|(k, _)| (*k).cmp(key)).ok()?;
            Some(&rows.get(index)?.1)'''
new='''            match rows.binary_search_by(|(k, _)| (*k).cmp(key)) {
                Ok(index) => rows.get(index).map(|(_, v)| v),
                Err(_) => None,
            }'''
assert old in s
s=s.replace(old,new)
