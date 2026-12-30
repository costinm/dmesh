use std::io;
use std::time::Duration;
mod hosts;
mod network;
mod shell;
mod watch;
mod wifi;

use clap::Parser;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use dmeshtui::browser::CommandBrowser;
use dmeshtui::commands::discover_commands;
use dmeshtui::local::LocalMeshSocket as Client;
use dmeshtui::{MeshClient, Role, UiModel};
use ratatui::Frame;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph};

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let mut terminal = setup_terminal()?;
    let result = run(&mut terminal, args);
    restore_terminal(&mut terminal)?;
    result
}

#[derive(Debug, Parser)]
#[command(name = "dmeshtui", about = "Terminal UI for mesh services")]
struct Args {
    /// FVal4 service socket (absolute path or unix:///path).
    #[arg(long, conflicts_with_all = ["gateway", "remote"], value_parser = socket_path)]
    endpoint: Option<std::path::PathBuf>,
    /// FVal4 gateway socket for directed requests.
    #[arg(long, value_parser = socket_path)]
    gateway: Option<std::path::PathBuf>,
    /// Device name, FQDN or ID resolved by the local mesh gateway.
    #[arg(long)]
    remote: Option<String>,
    /// Service catalog to use for raw commands.
    #[arg(long, alias = "target-app", default_value = "lmesh")]
    app: String,
    #[arg(long)]
    max_messages: Option<usize>,
}

fn socket_path(value: &str) -> Result<std::path::PathBuf, String> {
    let path = std::path::PathBuf::from(value.strip_prefix("unix://").unwrap_or(value));
    if !path.is_absolute() {
        return Err("Expected an absolute FVal4 seqpacket socket path".into());
    }
    Ok(path)
}

fn run(terminal: &mut Terminal<CrosstermBackend<io::Stdout>>, args: Args) -> anyhow::Result<()> {
    let mut client = Client::new(args.app.clone(), args.endpoint, args.gateway, args.remote)?;
    let (commands, services) = discover_commands();
    let mut model = UiModel::new(client.label());
    model.active_service = args.app;
    if let Some(max) = args.max_messages {
        model.max_messages = max;
    }
    if commands.is_empty() {
        model.push_error("No installed schemas. Check the DMesh package or MESH_SCHEMA_DIR.");
    }
    let mut browser = CommandBrowser::new(commands, services);

    let mut shell = shell::Shell::default();
    let mut wifi: Option<wifi::View> = None;
    let mut picker: Option<hosts::Picker> = None;
    loop {
        for command in client.poll()? {
            model.push_system(format!("$ {command}"));
        }
        shell.watch.tick(&model.title);
        terminal.draw(|frame| {
            shell.draw(frame, &mut model, wifi.as_ref(), picker.as_mut());
            if model.show_palette {
                draw_palette(frame, &browser, frame.area());
            }
        })?;

        if !event::poll(Duration::from_millis(200))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind == KeyEventKind::Release {
            continue;
        }
        if key.code == KeyCode::Char('q') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return Ok(());
        }
        if let Some(view) = wifi.as_mut().filter(|v| v.confirming()) {
            if key.kind == KeyEventKind::Press {
                let size = terminal.size()?;
                if key.code == KeyCode::Char('y')
                    && key.modifiers.is_empty()
                    && size.width >= 40
                    && size.height >= 12
                {
                    view.archive(&mut model);
                    view.key(key.code, &mut client);
                } else {
                    view.key(KeyCode::Esc, &mut client);
                }
            }
            continue;
        }
        if !model.show_palette && !shell.watch.open && shell.scroll(key.code, &mut model) {
            continue;
        }
        let mut shortcut = None;
        if !model.show_palette {
            match shell.menu_key(key) {
                shell::MenuKey::Handled => continue,
                shell::MenuKey::Run(command) => shortcut = Some(command),
                shell::MenuKey::Pass => {}
            }
        }
        if shortcut.is_some() {
            shell.watch.open = false;
            shell.close_mesh(&mut model);
            if let Some(view) = wifi.take() {
                view.archive(&mut model);
            }
            picker = None;
        }
        if key.code == KeyCode::Char('/')
            && (wifi.is_some()
                || picker.is_some()
                || shell.mesh.is_some()
                || shell.watch.open
                || model.show_palette)
        {
            shell.watch.open = false;
            shell.close_mesh(&mut model);
            // Leaving Wi-Fi also drops any pending switch confirmation.
            if let Some(view) = wifi.take() {
                view.archive(&mut model);
            }
            picker = None;
            model.show_palette = false;
            model.input = "/".into();
            shell.cursor = 1;
            model.scroll_offset = 0;
            continue;
        }
        if shell.watch.open {
            let watch = &mut shell.watch;
            if let Err(e) = watch.key(key.code, &client) {
                watch.notice = e.to_string();
            }
            continue;
        }
        if let Some(view) = &mut shell.mesh {
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => shell.close_mesh(&mut model),
                KeyCode::Up => view.offset = view.offset.saturating_sub(1),
                KeyCode::Down => view.offset += 1,
                KeyCode::Char('r') => {
                    shell.close_mesh(&mut model);
                    shell.mesh = Some(network::View::load(&client));
                }
                _ => {}
            }
            continue;
        }
        if let Some(view) = &mut wifi {
            if matches!(key.code, KeyCode::Char('s' | 'b' | 'r' | 'c')) {
                view.archive(&mut model);
            }
            model.scroll_offset = 0;
            if !view.key(key.code, &mut client) {
                view.archive(&mut model);
                wifi = None;
            }
            continue;
        }
        if let Some(view) = &mut picker {
            match key.code {
                KeyCode::Esc => picker = None,
                KeyCode::Up => view.state.select_previous(),
                KeyCode::Down => view.state.select_next(),
                KeyCode::Char('r') => *view = hosts::Picker::load(),
                KeyCode::Enter => {
                    if let Some(dest) = view.selected() {
                        select_target(&mut model, &mut client, Some(dest));
                        picker = None;
                    }
                }
                _ => {}
            }
            continue;
        }
        let command = shortcut.or(match key.code {
            KeyCode::Enter if model.input.trim().starts_with('/') => Some(model.input.trim()),
            _ => None,
        });
        if let Some(line) = command.filter(|_| !model.show_palette) {
            model.scroll_offset = 0;
            let (verb, arg) = line
                .split_once(char::is_whitespace)
                .map(|(v, a)| (v, a.trim()))
                .unwrap_or((line, ""));
            match verb {
                "/watch" => {
                    shell
                        .watch
                        .browse(&model.active_service, browser.all_commands());
                    shell.watch.browsing = arg.is_empty();
                    if let Err(e) = shell.watch.command(arg, &client) {
                        model.push_error(e.to_string());
                    }
                }
                "/hosts" if arg.is_empty() => picker = Some(hosts::Picker::load()),
                "/mesh" if arg.is_empty() => shell.mesh = Some(network::View::load(&client)),
                "/wifi" => match wifi::View::open(arg, &mut client) {
                    Ok(view) => wifi = Some(view),
                    Err(e) => model.push_error(e.to_string()),
                },
                "/commands" => {
                    browser.clear();
                    for c in arg.chars() {
                        browser.input(c);
                    }
                    model.show_palette = true;
                }
                "/service" => {
                    if arg.is_empty() {
                        let names = browser
                            .services()
                            .iter()
                            .map(|s| s.name.as_str())
                            .collect::<Vec<_>>();
                        model.push_system(format!(
                            "Active: {} · Installed: {}",
                            model.active_service,
                            names.join(", ")
                        ));
                    } else if browser.services().iter().any(|s| s.name == arg) {
                        model.active_service = arg.to_owned();
                        client.set_active_service(arg);
                        model.push_system(format!("Active service: {arg}"));
                    } else {
                        model.push_error(
                            "Unknown service. Use /service to list installed services.",
                        );
                    }
                }
                "/connect" if !arg.is_empty() => {
                    let dest = arg.to_owned();
                    select_target(&mut model, &mut client, Some(&dest));
                }
                "/local" if arg.is_empty() => select_target(&mut model, &mut client, None),
                "/" | "/help" if arg.is_empty() => model.push_system(dmeshtui::HELP_TEXT),
                "/save" | "/sessions" if arg.is_empty() => model.submit_current(&mut client),
                "/quit" if arg.is_empty() => return Ok(()),
                "/inbox" | "/chat" if arg.is_empty() => {
                    // Reuse the owner's local Maildir UI. No content enters the RPC
                    // history or the selected remote service.
                    let view = if verb == "/chat" { "chat" } else { "mail" };
                    restore_terminal(terminal)?;
                    let run = |path: &str| {
                        std::process::Command::new(path)
                            .args(["tui", "--view", view])
                            .status()
                    };
                    let result = match run("remote-notify") {
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            run("/opt/remote-unlock/bin/remote-notify")
                        }
                        result => result,
                    };
                    *terminal = setup_terminal()?;
                    match result {
                        Ok(status) if status.success() => {}
                        Ok(status) => model.push_error(format!("Local inbox exited: {status}")),
                        Err(err) => model.push_error(format!("Local remote-notify: {err}")),
                    }
                }
                _ => model
                    .push_error("Unknown command or missing argument. Type /help for commands."),
            }
            if shortcut.is_none() {
                model.input.clear();
                shell.cursor = 0;
            }
            continue;
        }

        if !model.show_palette && shell.edit(&mut model.input, key) {
            continue;
        }
        handle_key(&mut model, &mut browser, &mut client, &key)?;
        if matches!(key.code, KeyCode::Enter) {
            shell.cursor = model.input.len();
        }
    }
}

fn select_target(model: &mut UiModel, client: &mut Client, target: Option<&str>) {
    match client.select_target(target) {
        Ok(()) => {
            model.title = client.label();
            model.push_system(format!("Destination: {}", model.title));
        }
        Err(e) => model.push_error(e.to_string()),
    }
}

// ============ KEY HANDLING ============

fn handle_key(
    model: &mut UiModel,
    browser: &mut CommandBrowser,
    client: &mut Client,
    key: &crossterm::event::KeyEvent,
) -> anyhow::Result<bool> {
    // Ctrl-P: toggle command palette
    if key.code == KeyCode::Char('p') && key.modifiers.contains(KeyModifiers::CONTROL) {
        model.show_palette = !model.show_palette;
        if model.show_palette {
            browser.clear();
        }
        return Ok(false);
    }

    // Ctrl-N: cycle active service
    if key.code == KeyCode::Char('n') && key.modifiers.contains(KeyModifiers::CONTROL) {
        model.cycle_service(browser.services());
        client.set_active_service(&model.active_service);
        model.push_system(format!("active service: {}", model.active_service));
        return Ok(false);
    }

    // Palette is open — handle palette keys
    if model.show_palette {
        return handle_palette_key(model, browser, client, key);
    }

    // Global shortcuts
    if key.code == KeyCode::Char('?') && model.input.is_empty() {
        model.push_system(dmeshtui::HELP_TEXT);
        return Ok(false);
    }

    // Normal mode keys
    match key.code {
        KeyCode::Enter => model.submit_current(client),
        KeyCode::Up => model.scroll_offset = model.scroll_offset.saturating_add(1),
        KeyCode::Down => model.scroll_offset = model.scroll_offset.saturating_sub(1),
        _ => {}
    }
    Ok(false)
}

fn handle_palette_key(
    model: &mut UiModel,
    browser: &mut CommandBrowser,
    client: &mut Client,
    key: &crossterm::event::KeyEvent,
) -> anyhow::Result<bool> {
    let exiting = match key.code {
        KeyCode::Esc => {
            model.show_palette = false;
            browser.clear();
            false
        }
        KeyCode::Char('q') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            model.show_palette = false;
            true
        }
        KeyCode::Char(c) => {
            browser.input(c);
            false
        }
        KeyCode::Backspace => {
            browser.backspace();
            false
        }
        KeyCode::Up => {
            browser.select_up();
            false
        }
        KeyCode::Down => {
            browser.select_down();
            false
        }
        KeyCode::Enter => {
            if let Some(cmd) = browser.selected_command() {
                model.active_service = cmd.service.clone();
                client.set_active_service(&cmd.service);
                model.input.clear();
                model.input.push_str(&cmd.name);
                for param in &cmd.params {
                    if param.required {
                        model.input.push(' ');
                        model.input.push_str(&param.name);
                        model.input.push('=');
                    }
                }
            }
            model.show_palette = false;
            browser.clear();
            false
        }
        _ => false,
    };
    Ok(exiting)
}

// ============ COMMAND PALETTE (centered overlay) ============

fn draw_palette(frame: &mut Frame<'_>, browser: &CommandBrowser, screen: Rect) {
    let palette_w = screen.width.min(100);
    let matches = browser.matches();
    let command_count = matches.len();
    let max_visible = (screen.height.saturating_sub(6)) as usize;
    let visible_count = command_count.min(max_visible);
    let palette_h = (3 + visible_count as u16).min(screen.height.saturating_sub(2));

    let palette_area = Rect {
        x: (screen.width - palette_w) / 2,
        y: 2,
        width: palette_w,
        height: palette_h,
    };

    frame.render_widget(Clear, palette_area);
    frame.render_widget(
        Block::default().style(Style::default().bg(Color::Rgb(30, 30, 46))),
        palette_area,
    );

    let inner = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .margin(0)
        .split(palette_area);

    let filter_text = format!(
        " > {} (Enter: select · /: command · Esc: close)",
        browser.filter_text()
    );
    let filter_style = Style::default()
        .fg(Color::Yellow)
        .bg(Color::Rgb(30, 30, 46))
        .add_modifier(Modifier::BOLD);
    frame.render_widget(Paragraph::new(filter_text).style(filter_style), inner[0]);

    if !matches.is_empty() && inner[1].height > 0 {
        let sel = browser.selected_index();
        let entries = browser.all_commands();
        let visible_height = inner[1].height.saturating_sub(2) as usize;

        let skip = if sel >= visible_height {
            sel - visible_height + 1
        } else {
            0
        };

        let mut items: Vec<ListItem> = Vec::new();
        let mut shown = 0;

        for (match_idx, &idx) in matches.iter().enumerate().skip(skip) {
            if shown >= visible_height {
                break;
            }
            let entry = &entries[idx];
            let is_selected = match_idx == sel;
            let style = if is_selected {
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };
            let params: Vec<String> = entry
                .params
                .iter()
                .filter(|p| is_selected || p.required)
                .map(|p| {
                    format!(
                        "{}{}:{}",
                        p.name,
                        if p.required { "" } else { "?" },
                        p.param_type
                    )
                })
                .collect();
            let param_str = if params.is_empty() {
                String::new()
            } else {
                format!(" [{}]", params.join(", "))
            };
            let desc = if entry.description.is_empty() {
                "(no description)"
            } else {
                &entry.description
            };
            let text = format!("{} · {}{}: {}", entry.service, entry.name, param_str, desc);
            items.push(ListItem::new(text).style(style));
            shown += 1;
        }

        frame.render_widget(
            List::new(items)
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .border_style(Style::default().fg(Color::Yellow)),
                )
                .style(Style::default().bg(Color::Rgb(30, 30, 46))),
            inner[1],
        );
    }
}

// ============ TERMINAL SETUP ============

fn setup_terminal() -> anyhow::Result<Terminal<CrosstermBackend<io::Stdout>>> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    Ok(Terminal::new(backend)?)
}

fn restore_terminal(terminal: &mut Terminal<CrosstermBackend<io::Stdout>>) -> anyhow::Result<()> {
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    Ok(())
}
