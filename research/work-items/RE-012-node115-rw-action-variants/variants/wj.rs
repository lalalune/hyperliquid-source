        let key = format!("compute_{access}/{action}");
        let primary = primary
            .as_ref()
            .and_then(|m| threshold(m, &key))
            .copied()
            .unwrap_or(0.02);
        let secondary = secondary
            .as_ref()
            .and_then(|m| threshold(m, &key))
            .copied()
            .unwrap_or_else(|| if access == Access::Read { 0.5 } else { 0.25 });
