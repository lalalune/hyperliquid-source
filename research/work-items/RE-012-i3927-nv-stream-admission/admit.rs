    #[inline(never)]
    pub fn admit(&mut self, block: Signed) -> Result<Option<Batch>, Fail> {
        let parent = block.block.parent();
        let expected = self.blocks.last().map_or(self.last_send_round, |x| next(x.block.round()));
        if parent != expected { return Err(Fail::F48(parent)); }
        if let Some(proof) = &block.block.proof {
            let round = proof.round;
            let mut blocks = std::mem::take(&mut self.blocks);
            blocks.push(block);
            Ok(Some(Batch { blocks, round }))
        } else {
            if self.blocks.len() >= 100 { return Err(Fail::F46("Too many unconfirmed blocks".to_owned())); }
            self.blocks.push(block);
            Ok(None)
        }
    }
