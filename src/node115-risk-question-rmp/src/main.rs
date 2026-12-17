#![forbid(unsafe_code)]
//! Independently authored: MessagePack (rmp-serde) serialization of a risk question-book Question.
use serde::Serialize;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod book {
    use serde::Serialize;
    use std::collections::BTreeSet;

    #[derive(Serialize, Default)]
    pub struct QuestionSpec {
        #[serde(rename = "N")]
        pub name: String,
        #[serde(rename = "D")]
        pub description: String,
        #[serde(rename = "u")]
        pub fallback: std::cell::Cell<u64>,
        #[serde(rename = "o")]
        pub outcomes: BTreeSet<(u64, u64)>,
    }

    #[derive(Serialize, Default)]
    pub struct Question {
        #[serde(rename = "N")]
        pub name: String,
        #[serde(rename = "D")]
        pub description: String,
        #[serde(rename = "u")]
        pub fallback: std::cell::Cell<u64>,
        #[serde(rename = "o")]
        pub outcomes: BTreeSet<u64>,
        #[serde(rename = "so")]
        pub settled: BTreeSet<(u64, u64)>,
    }

    #[derive(Serialize, Default)]
    pub struct TaggedName {
        #[serde(rename = "t")]
        pub tag: std::cell::Cell<u64>,
        #[serde(rename = "n")]
        pub name: String,
    }
}
use book::{TaggedName, Question, QuestionSpec};

fn main() {
    let mut t = std::collections::BTreeMap::new();
    t.insert(1u64, TaggedName::default());
    let _ = black_box(rmp_serde::to_vec(black_box(&t)));
    let mut m = std::collections::BTreeMap::new();
    m.insert(1u64, QuestionSpec::default());
    let _ = black_box(rmp_serde::to_vec(black_box(&m)));
    let mut q = std::collections::BTreeMap::new();
    q.insert(1u64, Question::default());
    let _ = black_box(rmp_serde::to_vec(black_box(&q)));
    let _ = black_box(rmp_serde::to_vec(black_box(&Question::default())));
    let _ = black_box(rmp_serde::to_vec_named(black_box(&Question::default())));
    let _ = black_box(rmp_serde::to_vec(black_box(&QuestionSpec::default())));
    let _ = black_box(rmp_serde::to_vec_named(black_box(&QuestionSpec::default())));
    let _ = black_box(rmp_serde::to_vec(black_box(&TaggedName::default())));
    let _ = black_box(rmp_serde::to_vec_named(black_box(&TaggedName::default())));
}
