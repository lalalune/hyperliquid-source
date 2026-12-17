//! Capture one typed handoff at the serializer boundary. No handler executes.
#![allow(dead_code)]
mod dispatch_model;
mod variants;
use dispatch_model::*;
use variants::ACTION_VARIANTS;

type Tagged = variants::Tagged<usize>;

#[derive(Debug, PartialEq, Eq)]
pub enum Input {
    Unit(&'static str),
    Spot(u32),
    Stream(u64, u64),
    Address(usize),
}

pub struct Event {
    receiver: Option<usize>,
    context: Tagged,
    input: Input,
}

impl Tagged {
    fn event(self, i: usize, input: Input) -> Event {
        Event {
            receiver: Some(i),
            context: self,
            input,
        }
    }
}

#[inline(never)]
fn unit(context: Tagged, name: &'static str) -> Event {
    Event {
        receiver: None,
        context,
        input: Input::Unit(name),
    }
}
