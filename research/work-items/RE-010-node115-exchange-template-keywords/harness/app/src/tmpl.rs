use ext::{DispatchError, L1Map};
use std::hint::black_box;

pub enum Extra {
    None,
    Other,
    Pair(String, String),
}

pub struct Template {
    pub question: String,
    pub description: String,
    pub keywords: L1Map<String, u64>,
    pub extra: Extra,
}

impl Default for Template {
    fn default() -> Self {
        Template { question: String::new(), description: String::new(), keywords: L1Map::Small(Default::default()), extra: Extra::None }
    }
}

impl Template {
    pub fn check_keywords(&self) -> Result<(), DispatchError> {
        let mut texts = vec![&self.question, &self.description];
        if let Extra::Pair(a, b) = &self.extra {
            texts.extend_from_slice(&[a, b]);
        }
        for keyword in self.keywords.keys() {
            let pattern = format!("{{{}}}", keyword);
            if !texts.iter().any(|text| text.contains(&pattern)) {
                return Err(DispatchError::Msg("unused template keyword"));
            }
        }
        Ok(())
    }
}

#[inline(never)]
pub fn caller_a(t: &Template) -> bool {
    black_box(t.check_keywords()).is_ok()
}

#[inline(never)]
pub fn caller_b(t: &Template) -> bool {
    black_box(black_box(t).check_keywords()).is_err()
}


#[inline(never)]
pub fn company_contains(a: &String, b: &String) -> bool {
    black_box(a).contains(black_box(b))
}


#[inline(never)]
pub fn company_reserve(v: &mut Vec<u32>, n: usize) {
    black_box(v).reserve(black_box(n));
}
