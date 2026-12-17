#![forbid(unsafe_code)]
mod tuples_rmp;
mod visitors_content;

pub fn exercise_all(raw: &[u8]) {
    tuples_rmp::run_tuples(raw);
    visitors_content::run_vc(raw);
}
