use crate::commands::{MeshCommand, ServiceInfo};
use fuzzy_matcher::{FuzzyMatcher, skim::SkimMatcherV2};

pub struct CommandBrowser {
    commands: Vec<MeshCommand>,
    services: Vec<ServiceInfo>,
    filter: String,
    selected: usize,
    matches: Vec<usize>,
}

impl CommandBrowser {
    pub fn new(commands: Vec<MeshCommand>, services: Vec<ServiceInfo>) -> Self {
        Self {
            matches: (0..commands.len()).collect(),
            commands,
            services,
            filter: String::new(),
            selected: 0,
        }
    }

    pub fn input(&mut self, c: char) {
        self.filter.push(c);
        self.rebuild_matches();
    }

    pub fn backspace(&mut self) {
        self.filter.pop();
        self.rebuild_matches();
    }

    pub fn clear(&mut self) {
        self.filter.clear();
        self.rebuild_matches();
    }

    pub fn select_up(&mut self) {
        self.selected = self
            .selected
            .checked_sub(1)
            .unwrap_or_else(|| self.matches.len().saturating_sub(1));
    }

    pub fn select_down(&mut self) {
        self.selected = (self.selected + 1).min(self.matches.len().saturating_sub(1));
    }

    pub fn selected_command(&self) -> Option<&MeshCommand> {
        self.commands.get(*self.matches.get(self.selected)?)
    }

    pub fn filter_text(&self) -> &str {
        &self.filter
    }
    pub fn matches(&self) -> &[usize] {
        &self.matches
    }
    pub fn selected_index(&self) -> usize {
        self.selected
    }
    pub fn all_commands(&self) -> &[MeshCommand] {
        &self.commands
    }
    pub fn services(&self) -> &[ServiceInfo] {
        &self.services
    }

    fn rebuild_matches(&mut self) {
        self.selected = 0;
        if self.filter.is_empty() {
            self.matches = (0..self.commands.len()).collect();
            return;
        }
        let matcher = SkimMatcherV2::default();
        let mut hits: Vec<_> = self
            .commands
            .iter()
            .enumerate()
            .filter_map(|(i, cmd)| {
                let score = [&cmd.name, &cmd.service, &cmd.group, &cmd.description]
                    .into_iter()
                    .filter_map(|s| matcher.fuzzy_match(s, &self.filter))
                    .max()?;
                Some((std::cmp::Reverse(score), i))
            })
            .collect();
        hits.sort_unstable();
        self.matches = hits.into_iter().map(|(_, i)| i).collect();
    }
}
