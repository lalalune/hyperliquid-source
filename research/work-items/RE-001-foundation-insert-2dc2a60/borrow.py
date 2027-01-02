"""Specialize the scratch copy of vacant insert. Run inside a fresh build."""
from pathlib import Path
p = Path("base/src/l1_map/entry.rs")
s = p.read_text()
old = """    pub fn insert(self, value: V) -> &'a mut V {
        self.insert_entry(value).into_mut()
    }"""
new = """    #[inline(always)]
    pub fn insert(self, value: V) {
        self.add(value);
    }

    fn add(self, value: V) {
        let entry = match self {
            Self::Small { map, idx, key } => {
                map.insert(idx, (key, value));
                &mut OccupiedEntry::Small { map, idx }
            }
            Self::Large(edge) => &mut OccupiedEntry::Large(edge.insert_entry(value)),
        };
        entry.get_mut();
    }"""
if not (s.count(old) == 1):
    raise AssertionError()
s = s.replace(old, new)
s = s.replace("entry.insert(default)", "entry.insert_entry(default).into_mut()")
s = s.replace("entry.insert(make())", "entry.insert_entry(make()).into_mut()")
s = s.replace("pub fn get_mut", "#[inline(always)] pub fn get_mut")
s = s.replace("pub fn into_mut", "#[inline(always)] pub fn into_mut")
p.write_text(s)
