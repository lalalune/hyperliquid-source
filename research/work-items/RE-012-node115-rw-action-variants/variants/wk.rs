        let key = format!("compute_{access}/{action}");
        let primary = primary
            .as_ref()
            .and_then(|m| threshold(m, &key))
            .copied()
            .unwrap_or(0.02);
        let default = if let Access::Read = access { 0.5 } else { 0.25 };
        let secondary = secondary
            .as_ref()
            .and_then(|m| threshold(m, &key))
            .copied()
            .unwrap_or(default);
