//! Owned pair collection and path projection for supplied startup outcomes.
use node115_startup_admission::{Entry, Metadata, View};
use std::collections::BTreeSet;

fn mapped_path<'a>(entry: &Entry<'a>) -> Option<(&'a str, bool)> {
    let Entry::Path {
        joined_path_bytes,
        metadata,
    } = *entry
    else {
        return None;
    };
    let directory = match metadata {
        Metadata::Failed => false,
        Metadata::Mode(mode) => mode & 0xf000 == 0x4000,
    };
    Some((std::str::from_utf8(joined_path_bytes).ok()?, directory))
}

/// Consume the pair set at the 0x153f470 / 0x1540a40 boundary. Move each
/// retained string into the vector handed to the next collector. Rejected
/// rows do not contribute to the initial allocation or subsequent growth.
pub fn project_paths(view: View, pairs: BTreeSet<(String, bool)>) -> Vec<String> {
    let mut paths = Vec::new();
    for (path, directory) in pairs {
        if directory == (view == View::Directories) {
            paths.push(path);
        }
    }
    paths
}

/// Apply the common pair collector before projection. Unlike [`node115_startup_admission::admit_listing`],
/// this collapses repeated (path, directory) pairs and yields lexical order.
/// A path observed with both flags remains eligible in both views.
pub fn admit_collected_listing<E>(
    view: View,
    listing: Result<&[Entry<'_>], E>,
) -> Result<Vec<String>, E> {
    let pairs = listing?
        .iter()
        .filter_map(mapped_path)
        .map(|(path, directory)| (path.to_owned(), directory))
        .collect();
    Ok(project_paths(view, pairs))
}
