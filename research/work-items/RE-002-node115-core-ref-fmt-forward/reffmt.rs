use std::fmt;
pub struct One<'a> { pub a: &'a [u8; 32] }
pub struct Two<'a> { pub a: &'a &'a [u8; 32] }
impl fmt::Debug for One<'_> { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_tuple("One").field(&self.a).finish() } }
impl fmt::Debug for Two<'_> { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_tuple("Two").field(&self.a).finish() } }
pub fn p(x: &[u8; 32], f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Debug::fmt(x, f) }
pub fn q(x: &[u8; 32], f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_list().entry(x).finish() }
