//! Not part of the claim; see `text`.
use std::collections::HashMap;

pub fn positions(names: &[String]) -> HashMap<String, usize> {
    names.iter().cloned().enumerate().map(|(at, name)| (name, at)).collect()
}
