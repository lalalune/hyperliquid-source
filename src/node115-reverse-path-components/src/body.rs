//! Reverse iteration from the Unix Body/Body state in node #115.
//! See RE-001-node115-part-foundation-10-proof. The fresh constructor
//! protects prefixes that are ordinary separators or dots in this state.
use node115_reverse_path_components::Component;

#[derive(Clone, Debug)]
pub struct Body<'a> {
    path: &'a [u8],
    end: usize,
}

impl<'a> Body<'a> {
    /// Supply the raw unconsumed suffix, before trimming either edge.
    pub fn new(path: &'a [u8]) -> Self {
        Self {
            path,
            end: path.len(),
        }
    }

    fn last(&self, end: usize) -> (usize, usize) {
        match self.path[..end].iter().rposition(|&b| b == b'/') {
            Some(i) => (i + 1, end - i),
            None => (0, end),
        }
    }

    /// Return a borrowed view. Leading skips advance even an empty view.
    pub fn remaining(&self) -> &'a [u8] {
        let mut tail = &self.path[..self.end];
        loop {
            tail = match tail {
                [b'/', rest @ ..] | [b'.', b'/', rest @ ..] => rest,
                [b'.'] => &tail[1..],
                _ => break,
            };
        }
        let front = self.end - tail.len();
        let mut end = self.end;
        while end > front {
            let (start, consumed) = self.last(end);
            if !matches!(&self.path[start..end], [] | [b'.']) {
                break;
            }
            end -= consumed;
        }
        &self.path[front..end]
    }

    pub fn next_back(&mut self) -> Option<Component<'a>> {
        while self.end != 0 {
            let (start, consumed) = self.last(self.end);
            let part = &self.path[start..self.end];
            self.end -= consumed;
            match part {
                [] | [b'.'] => continue,
                b".." => return Some(Component::Parent),
                name => return Some(Component::Normal(name)),
            }
        }
        None
    }
}
