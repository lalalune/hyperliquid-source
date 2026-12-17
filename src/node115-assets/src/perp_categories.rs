//! Read-only projection of the node #115 `perpCategories` rows.

use std::collections::BTreeMap;

use crate::{PerpAsset, PerpMeta};

/// The metadata and category strings from one paired perpetual DEX and clearinghouse.
pub struct PerpCategoriesInput<'a> {
    pub metadata: &'a PerpMeta,
    pub annotations: &'a BTreeMap<PerpAsset, String>,
}

/// The native sort's winner for this conflicting name is unresolved above 20 rows.
#[derive(Debug, Eq, PartialEq)]
pub struct UnresolvedCategoryTie<'a> {
    pub name: &'a str,
}

/// Resolve names and return `(coin name, category)` rows in lexical coin order.
///
/// Supply DEX inputs in registry order. Within each DEX, the annotation map
/// supplies ascending asset IDs. The native name resolver uses an empty name
/// when the annotation's PDI or local asset index does not match its metadata.
/// The verified small sort retains the last annotation for each repeated name.
pub fn project<'a>(
    dexs: &[PerpCategoriesInput<'a>],
) -> Result<Vec<(&'a str, &'a str)>, UnresolvedCategoryTie<'a>> {
    let is_small = dexs
        .iter()
        .map(|dex| dex.annotations.len())
        .fold(0usize, usize::saturating_add)
        <= 20;

    let mut rows = BTreeMap::new();
    for dex in dexs {
        for (asset, category) in dex.annotations {
            let (pdi, index) = asset.split();
            let name = dex
                .metadata
                .universe
                .get(index as usize)
                .filter(|_| pdi == dex.metadata.pdi)
                .map_or("", |asset| asset.name.as_str());
            if let Some(previous) = rows.insert(name, category.as_str())
                && !is_small
                && previous != category
            {
                return Err(UnresolvedCategoryTie { name });
            }
        }
    }
    Ok(rows.into_iter().collect())
}
