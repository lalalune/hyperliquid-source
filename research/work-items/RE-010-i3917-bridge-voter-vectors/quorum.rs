    fn quorum<R>(&self, a: &impl Quorum<A, R>, r: &R, b: &impl Quorum<B, R>) -> bool {
        a.reached(r, &self.first.iter().map(|(k, _)| k).cloned().collect())
            && b.reached(r, &self.second.iter().map(|(k, _)| k).cloned().collect())
    }
