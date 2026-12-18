use rayon::prelude::*;

#[no_mangle]
pub fn collect_rows(source: &[Input], ctx: &Context) -> Vec<(Key, Values)> {
    source
        .par_iter()
        .map(|item| (&item.key, &item.data))
        .filter_map(move |item| ctx.choose(item))
        .collect()
}
