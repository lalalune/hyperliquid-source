//! Ownership projection only. Observe actual Rust unwind order on synthetic values.
use std::cell::RefCell;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};

#[derive(Default)]
struct State<'a> {
    relationship: Relationship,
    name: Option<Text<'a>>,
    description: Option<Text<'a>>,
}

#[derive(Default)]
enum Relationship {
    #[default]
    Initial,
    Failing(FailDrop),
    Parent,
}

struct FailDrop;
impl Drop for FailDrop {
    fn drop(&mut self) {
        resume_unwind(Box::new(73u8));
    }
}

struct Text<'a>(String, char, &'a RefCell<String>);
impl Drop for Text<'_> {
    fn drop(&mut self) {
        if self.0.capacity() != 0 {
            self.2.borrow_mut().push(self.1);
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Stage {
    Before,
    Assign,
    After,
}

fn observe(stage: Stage, name_cap: Option<usize>, desc_cap: Option<usize>) -> String {
    let events = RefCell::new(String::new());
    let mut vault = State::default();
    if stage == Stage::Assign {
        vault.relationship = Relationship::Failing(FailDrop);
    }
    let failure = catch_unwind(AssertUnwindSafe(|| {
        let name = name_cap.map(|n| Text(String::with_capacity(n), 'N', &events));
        let description = desc_cap.map(|n| Text(String::with_capacity(n), 'D', &events));
        if stage == Stage::Assign {
            vault.relationship = Relationship::Parent;
        }
        if stage == Stage::After {
            vault.name = name;
            vault.description = description;
        }
        resume_unwind(Box::new(73u8))
    }));
    assert_eq!(failure.unwrap_err().downcast_ref::<u8>(), Some(&73));
    let parent = matches!(vault.relationship, Relationship::Parent);
    let drops = events.borrow().clone();
    format!("{}:{}", u8::from(parent), drops)
}

fn main() {
    for stage in [Stage::Before, Stage::Assign, Stage::After] {
        for name in [None, Some(0), Some(32)] {
            for desc in [None, Some(0), Some(64)] {
                println!("{}", observe(stage, name, desc));
            }
        }
    }
}

#[test]
fn unwind_preserves_assigned_values() {
    assert_eq!(observe(Stage::Before, Some(32), Some(64)), "0:DN");
    assert_eq!(observe(Stage::Assign, Some(32), Some(64)), "1:DN");
    assert_eq!(observe(Stage::After, Some(32), Some(64)), "0:");
}
