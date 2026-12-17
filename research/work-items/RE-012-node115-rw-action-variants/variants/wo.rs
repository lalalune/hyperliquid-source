        let key = format!("compute_{access}/{action}");
        drop(action);
        let primary = primary
            .as_ref()
            .and_then(|m| threshold(m, &key))
            .copied()
            .unwrap_or(0.02);
        let default = match access {
            Access::Read => 0.5,
            Access::Write => 0.25,
        };
        let secondary = secondary
            .as_ref()
            .and_then(|m| threshold(m, &key))
            .copied()
            .unwrap_or(default);
