//! Node #115 oracle rows of one market. `rows` compiles to 0x3db4e40.

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum OracleKind {
    First,
    Second,
    Third,
}

const COUNT: usize = 3;

/// What strum's `EnumIter` derive generates. A macro gives every overflow
/// check one source location, as a derive does, so the panics are shared.
macro_rules! enum_iter {
    () => {
        pub struct OracleKindIter {
            idx: usize,
            back_idx: usize,
        }

        impl OracleKind {
            pub fn iter() -> OracleKindIter {
                OracleKindIter { idx: 0, back_idx: 0 }
            }
        }

        impl OracleKindIter {
            fn get(&self, idx: usize) -> Option<OracleKind> {
                match idx {
                    0 => Some(OracleKind::First),
                    1 => Some(OracleKind::Second),
                    2 => Some(OracleKind::Third),
                    _ => None,
                }
            }
        }

        impl Iterator for OracleKindIter {
            type Item = OracleKind;

            fn next(&mut self) -> Option<OracleKind> {
                self.nth(0)
            }

            fn size_hint(&self) -> (usize, Option<usize>) {
                let left = if self.idx + self.back_idx >= COUNT {
                    0
                } else {
                    COUNT - self.idx - self.back_idx
                };
                (left, Some(left))
            }

            fn nth(&mut self, n: usize) -> Option<OracleKind> {
                let idx = self.idx + n + 1;
                if idx + self.back_idx > COUNT {
                    self.idx = COUNT;
                    None
                } else {
                    self.idx = idx;
                    self.get(idx - 1)
                }
            }
        }
    };
}

enum_iter!();

/// 16 bytes. 0x3d9b0c0 compares the tag, then `id`, then `kind`.
#[derive(Debug, PartialEq)]
pub enum Key {
    #[allow(dead_code)]
    Kind(OracleKind),
    Other { id: u64, kind: OracleKind },
}

/// 40 bytes, all unset here. The payload types are assumptions.
#[derive(Debug, Default, PartialEq)]
pub struct Value {
    pub a: Option<u64>,
    pub b: Option<u64>,
    pub c: Option<bool>,
    pub d: Option<bool>,
    pub e: Option<bool>,
}

/// One unset row per kind.
#[inline(never)]
pub fn rows(id: &u64) -> Vec<(Key, Value)> {
    let row = |kind| (Key::Other { id: *id, kind }, Value::default());
    OracleKind::iter().map(row).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gives_each_kind_once_in_order() {
        let kinds = [OracleKind::First, OracleKind::Second, OracleKind::Third];
        let expected = kinds.map(|kind| (Key::Other { id: 7, kind }, Value::default()));
        assert_eq!(rows(&7), expected);
    }

    #[test]
    fn counts_what_is_left() {
        let mut kinds = OracleKind::iter();
        assert_eq!(kinds.size_hint(), (3, Some(3)));
        assert_eq!(kinds.nth(1), Some(OracleKind::Second));
        assert_eq!(kinds.size_hint(), (1, Some(1)));
        assert_eq!(kinds.nth(1), None);
        assert_eq!(kinds.next(), None);
        assert_eq!(kinds.size_hint(), (0, Some(0)));
    }
}
