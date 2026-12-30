use super::{Role, UiModel, hosts, wifi};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Style, Stylize},
    text::{Line, Span},
    widgets::Paragraph,
};

const ACTIONS: &[(char, &str, &str)] = &[
    ('?', "Help", "/help"),
    ('r', "Status", "/wifi"),
    ('h', "Hosts", "/hosts"),
    ('n', "Mesh", "/mesh"),
    ('w', "Watch", "/watch"),
    ('i', "Inbox", "/inbox"),
    ('m', "Chat", "/chat"),
    ('s', "Scan", "/wifi scan"),
    ('b', "Best", "/wifi best"),
    ('c', "Cached", "/wifi cached"),
    ('l', "Local", "/local"),
    ('p', "Commands", "/commands"),
];

pub enum MenuKey {
    Pass,
    Handled,
    Run(&'static str),
}

#[derive(Default)]
pub struct Shell {
    pub watch: super::watch::Panel,
    pub mesh: Option<super::network::View>,
    pub cursor: usize,
    menu: Option<usize>,
    page: usize,
}

impl Shell {
    pub fn close_mesh(&mut self, model: &mut UiModel) {
        if let Some(view) = self.mesh.take() {
            model.push_user(format!("Mesh status · {}", model.title));
            model.push_system(view.lines.join("\n"));
            model.scroll_offset = 0;
        }
    }

    pub fn menu_key(&mut self, key: KeyEvent) -> MenuKey {
        if key.code == KeyCode::Char('x')
            && key
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            self.menu = if self.menu.is_some() { None } else { Some(1) };
            return MenuKey::Handled;
        }
        let n = ACTIONS.len();
        let index = match (self.menu, key.code) {
            (Some(_), KeyCode::Char(c)) => {
                let Some(i) = ACTIONS.iter().position(|a| a.0 == c.to_ascii_lowercase()) else {
                    self.menu = None;
                    return MenuKey::Handled;
                };
                i
            }
            (Some(i), KeyCode::Enter) => i,
            (focus, code) => {
                self.menu = match (focus, code) {
                    (None, KeyCode::Tab) => Some(1),
                    (Some(i), KeyCode::Tab | KeyCode::Right) => Some((i + 1) % n),
                    (Some(i), KeyCode::BackTab | KeyCode::Left) => Some((i + n - 1) % n),
                    (Some(_), KeyCode::Esc) => None,
                    (Some(_), _) => return MenuKey::Handled,
                    _ => return MenuKey::Pass,
                };
                return MenuKey::Handled;
            }
        };
        self.menu = None;
        MenuKey::Run(ACTIONS[index].2)
    }

    pub fn scroll(&self, key: KeyCode, model: &mut UiModel) -> bool {
        let offset = &mut model.scroll_offset;
        match key {
            KeyCode::PageUp => *offset = offset.saturating_add(self.page.max(1)),
            KeyCode::PageDown => *offset = offset.saturating_sub(self.page.max(1)),
            KeyCode::End if *offset > 0 => *offset = 0,
            _ => return false,
        }
        true
    }

    pub fn edit(&mut self, input: &mut String, key: KeyEvent) -> bool {
        let at = self.cursor;
        let previous = || input[..at].char_indices().next_back().map_or(0, |(i, _)| i);
        match key.code {
            KeyCode::Left => self.cursor = previous(),
            KeyCode::Right => self.cursor += input[at..].chars().next().map_or(0, char::len_utf8),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = input.len(),
            KeyCode::Backspace if at > 0 => {
                self.cursor = previous();
                input.remove(self.cursor);
            }
            KeyCode::Delete if at < input.len() => {
                input.remove(at);
            }
            KeyCode::Esc => {
                input.clear();
                self.cursor = 0;
            }
            KeyCode::Char('?') if input.is_empty() => return false,
            KeyCode::Char(c)
                if !key.modifiers.contains(KeyModifiers::CONTROL) && !c.is_control() =>
            {
                input.insert(at, c);
                self.cursor += c.len_utf8();
            }
            _ => return false,
        }
        true
    }

    pub fn draw(
        &mut self,
        frame: &mut Frame,
        model: &mut UiModel,
        wifi: Option<&wifi::View>,
        picker: Option<&mut hosts::Picker>,
    ) {
        let [menu, target, body, hints, prompt] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(0),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .areas(frame.area());
        let mut items = Vec::new();
        let compact = menu.width < 105;
        let prefix = if compact { "Ctrl-X" } else { " Ctrl-X " };
        for (i, (key, label, _)) in ACTIONS.iter().enumerate() {
            let label = match (compact, key) {
                (true, '?') => "?",
                (true, 'r') => "Net",
                (true, 'h') => "Host",
                (true, 'c') => "Cache",
                (true, 'l') => "Loc",
                (true, 'p') => "Cmd",
                _ => label,
            };
            let text = if label == "?" {
                " ?".into()
            } else {
                format!(" {key}:{label}")
            };
            let item = if Some(i) == self.menu {
                text.black().on_yellow().bold()
            } else {
                text.white().on_blue()
            };
            items.push(item);
            if Some(i) == self.menu {
                while items.len() > 1
                    && prefix.len() + items.iter().map(Span::width).sum::<usize>()
                        > menu.width as usize
                {
                    items.remove(0);
                }
            }
        }
        items.insert(0, prefix.black().on_cyan().bold());
        frame.render_widget(Paragraph::new(Line::from(items)).on_blue(), menu);
        let offset = model.scroll_offset;
        let mut title = format!(" {}  ·  {}", model.title, model.active_service);
        if self.watch.count() > 0 {
            title.push_str(&format!("  ·  {} watching", self.watch.count()));
        }
        frame.render_widget(Paragraph::new(title).cyan().bold(), target);

        if self.watch.open {
            self.watch.draw(frame, body);
            frame.render_widget(
                Paragraph::new(if self.watch.browsing {
                    " ↑↓ Select · Enter Start/Stop/Get · f Find · → Feed · PgUp/Dn Scroll · Esc Hide"
                } else {" ← Sources · ↑↓ Scroll · End Live · f Find · x Stop all · / Command · Esc Hide"})
                .black()
                .on_gray(),
                hints,
            );
            frame.render_widget(
                Paragraph::new(if self.watch.searching {
                    format!(" Find: {}▏", self.watch.filter)
                } else if !self.watch.notice.is_empty() {
                    self.watch.notice.clone()
                } else {
                    " Watch = live events · Get = one read · n NOW once · x Stop all"
                        .into()
                }),
                prompt,
            );
            return;
        }

        let panel = wifi
            .map(|view| view.height(body.width))
            .or_else(|| self.mesh.as_ref().map(|v| v.lines.len().min(12) as u16 + 2))
            .or_else(|| picker.as_ref().map(|p| p.height()))
            .unwrap_or(0);
        let reserve = if body.height >= 12 && !wifi.is_some_and(wifi::View::confirming) {
            4
        } else {
            0
        };
        let [history, active] = Layout::vertical([
            Constraint::Min(0),
            Constraint::Length(panel.min(body.height.saturating_sub(reserve))),
        ])
        .areas(body);
        self.page = history.height.saturating_sub(1) as usize;
        draw_history(frame, model, history);
        if let Some(view) = wifi {
            wifi::draw(frame, view, active);
        } else if let Some(view) = self.mesh.as_mut() {
            view.draw(frame, active);
        } else if let Some(view) = picker {
            view.draw(frame, active);
        }
        let help = if self.menu.is_some() {
            " Press a shortcut key or ← → and Enter   Esc Cancel"
        } else if wifi.is_some_and(wifi::View::confirming) && (body.width < 40 || body.height < 8) {
            " Enlarge to 40×12 to confirm · Esc Cancel"
        } else if wifi.is_some_and(wifi::View::confirming) {
            " y Confirm switch   Any other key cancels"
        } else if wifi.is_some() {
            " ↑↓ AP   Enter Connect   a Details   / Command   Esc Back   PgUp/Dn History"
        } else if self.mesh.is_some() {
            " ↑↓ Scroll mesh   r Refresh   PgUp/Dn History   / Command   Esc Back"
        } else if !active.is_empty() {
            " ↑↓ Host   Enter Select   / Command   Esc Back"
        } else {
            " Ctrl-X Menu   ↑↓ Scroll   PgUp/Dn History   / Help   Ctrl-N Service   Ctrl-Q Quit"
        };
        let text = if offset > 0 && model.scroll_offset > 0 && self.menu.is_none() {
            format!(" ↑ {} lines · End Latest  {help}", model.scroll_offset)
        } else {
            help.to_owned()
        };
        frame.render_widget(Paragraph::new(text).black().on_gray(), hints);
        let focused = active.is_empty() && self.menu.is_none() && !model.show_palette;
        self.draw_prompt(frame, prompt, &model.input, focused);
    }

    fn draw_prompt(&self, frame: &mut Frame, area: Rect, input: &str, focused: bool) {
        if area.width < 3 || area.is_empty() {
            return;
        }
        let mut start = self.cursor;
        let mut cells = 0;
        for (pos, ch) in input[..self.cursor].char_indices().rev() {
            let w = char_width(ch);
            if cells + w > area.width as usize - 3 {
                break;
            }
            start = pos;
            cells += w;
        }
        let value = if !focused && input.is_empty() {
            "Esc to return to the prompt"
        } else {
            &input[start..]
        };
        let style = if focused {
            Style::new().white().bold()
        } else {
            Style::new().dark_gray()
        };
        frame.render_widget(Paragraph::new(format!("› {value}")).style(style), area);
        if focused {
            frame.set_cursor_position((area.x + 2 + cells as u16, area.y));
        }
    }
}

fn char_width(c: char) -> usize {
    if c.is_ascii() {
        return 1;
    }
    Span::raw(c.encode_utf8(&mut [0; 4]) as &str).width()
}

pub(super) fn wrap_line(raw: &str, width: usize) -> Vec<String> {
    let mut chunks = vec![String::new()];
    let mut cells = 0;
    for c in raw.chars() {
        let c = if c.is_control() { ' ' } else { c };
        let w = char_width(c);
        if cells != 0 && cells + w > width {
            chunks.push(String::new());
            cells = 0;
        }
        chunks.last_mut().unwrap().push(c);
        cells += w;
    }
    chunks
}

fn draw_history(frame: &mut Frame, model: &mut UiModel, area: Rect) {
    if area.is_empty() {
        return;
    }
    let width = area.width.saturating_sub(2).max(1) as usize;
    let height = area.height as usize;
    let mut lines = Vec::new();
    // Build from the newest output up. A long session only needs the visible suffix.
    'messages: for msg in model.conversation.messages.iter().rev() {
        let (prefix, color) = match msg.role {
            Role::User => ("╭ ", Color::Yellow),
            Role::Assistant if msg.content.starts_with("error:") => ("│ ", Color::Red),
            Role::Assistant => ("│ ", Color::White),
            Role::System => ("│ ", Color::Cyan),
        };
        for raw in msg.content.split('\n').rev() {
            for chunk in wrap_line(raw, width).into_iter().rev() {
                lines.push(Line::from(format!("{prefix}{chunk}")).fg(color));
                if lines.len() >= height.saturating_add(model.scroll_offset) {
                    break 'messages;
                }
            }
        }
    }
    model.scroll_offset = model.scroll_offset.min(lines.len().saturating_sub(height));
    let visible: Vec<_> = lines.into_iter().skip(model.scroll_offset).rev().collect();
    let y = area.height - visible.len() as u16;
    frame.render_widget(
        Paragraph::new(visible),
        Rect::new(area.x, area.y + y, area.width, area.height - y),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{Terminal, backend::TestBackend};

    #[test]
    fn mesh_scroll_and_history_are_independent() {
        let mut shell = Shell::default();
        let mut model = UiModel::new("local");
        shell.mesh = Some(super::super::network::View {
            lines: (0..30).map(|i| format!("peer {i}")).collect(),
            offset: 100,
        });
        let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
        term.draw(|f| shell.draw(f, &mut model, None, None))
            .unwrap();
        assert_eq!(shell.mesh.as_ref().unwrap().offset, 18);
        assert_eq!(model.scroll_offset, 0);
        shell.close_mesh(&mut model);
        assert!(
            model
                .conversation
                .messages
                .last()
                .unwrap()
                .content
                .ends_with("peer 29")
        );
    }

    #[test]
    fn menu_is_navigable_without_function_keys() {
        let mut shell = Shell::default();
        shell.menu_key(KeyCode::Tab.into());
        shell.menu_key(KeyCode::Right.into());
        assert!(matches!(
            shell.menu_key(KeyCode::Enter.into()),
            MenuKey::Run("/hosts")
        ));
        shell.menu_key(KeyCode::Tab.into());
        shell.menu_key(KeyCode::Esc.into());
        assert!(matches!(
            shell.menu_key(KeyCode::Enter.into()),
            MenuKey::Pass
        ));
    }

    #[test]
    fn shortcuts_consume_one_key_and_plain_typing_passes_through() {
        let mut shell = Shell::default();
        for modifier in [KeyModifiers::CONTROL, KeyModifiers::ALT] {
            let prefix = KeyEvent::new(KeyCode::Char('x'), modifier);
            for &(key, _, command) in ACTIONS {
                let next = KeyEvent::from(KeyCode::Char(key));
                assert!(matches!(shell.menu_key(prefix), MenuKey::Handled));
                assert!(matches!(shell.menu_key(next), MenuKey::Run(cmd) if cmd == command));
                assert!(matches!(shell.menu_key(next), MenuKey::Pass));
            }
            shell.menu_key(prefix);
            shell.menu_key(KeyCode::Esc.into());
            assert!(matches!(
                shell.menu_key(KeyCode::Char('s').into()),
                MenuKey::Pass
            ));
        }
    }

    #[test]
    fn edit_does_not_split_utf8_or_overwrite_output() {
        let mut shell = Shell::default();
        let mut model = UiModel::new("local");
        model.push_system("retained result");
        for c in "wifi.scan iface=網界".chars() {
            shell.edit(&mut model.input, KeyCode::Char(c).into());
        }
        for code in [
            KeyCode::Left,
            KeyCode::Backspace,
            KeyCode::Char('A'),
            KeyCode::End,
        ] {
            shell.edit(&mut model.input, code.into());
        }
        assert_eq!(model.input, "wifi.scan iface=A界");
        let mut terminal = Terminal::new(TestBackend::new(18, 10)).unwrap();
        terminal
            .draw(|f| shell.draw(f, &mut model, None, None))
            .unwrap();
        let screen = terminal.backend().buffer();
        assert_eq!(screen[(2, 7)].symbol(), "r");
        assert_eq!(screen[(15, 9)].symbol(), "界");
    }

    #[test]
    fn scroll_is_bounded_and_small_results_share_the_screen() {
        let mut shell = Shell::default();
        let mut model = UiModel::new("local");
        model.push_system("previous");
        let view = wifi::View::default();
        let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
        term.draw(|f| shell.draw(f, &mut model, Some(&view), None))
            .unwrap();
        let screen = term.backend().buffer();
        assert_eq!(screen[(2, 16)].symbol(), "p");
        assert_eq!(screen[(0, 17)].symbol(), "┌");
        model.push_system("line\n".repeat(40));
        shell.scroll(KeyCode::PageUp, &mut model);
        term.draw(|f| shell.draw(f, &mut model, Some(&view), None))
            .unwrap();
        assert!(model.scroll_offset > 0);
        shell.scroll(KeyCode::End, &mut model);
        assert_eq!(model.scroll_offset, 0);
        for (w, h) in [(1, 1), (10, 4), (36, 10)] {
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            term.draw(|f| shell.draw(f, &mut model, Some(&view), None))
                .unwrap();
        }
    }
}
