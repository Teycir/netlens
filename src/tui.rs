//! Interactive terminal UI. The TUI hosts the collector core (the only writer);
//! the read-only query functions are reused for export and inspection.

use crate::events;
use crate::logging::Level;
use crate::model::Frame as DataFrame;
use crate::model::*;
use crate::monitor::{MonitorConfig, MonitorCore};
use crate::query;
use crate::store::{self, Store};
use crossterm::event::{self, Event as CEvent, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Wrap};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_TUI_EVENTS: usize = 500;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Processes,
    Events,
    Help,
}

impl Tab {
    fn from_index(i: usize) -> Self {
        match i {
            0 => Self::Overview,
            1 => Self::Processes,
            2 => Self::Events,
            _ => Self::Help,
        }
    }
    fn index(self) -> usize {
        match self {
            Self::Overview => 0,
            Self::Processes => 1,
            Self::Events => 2,
            Self::Help => 3,
        }
    }
    const TITLES: [&'static str; 4] = ["1 Overview", "2 Processes", "3 Events", "4 Help"];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SortMode {
    Activity,
    Connections,
    Pid,
    Name,
}

impl SortMode {
    fn next(self) -> Self {
        match self {
            Self::Activity => Self::Connections,
            Self::Connections => Self::Pid,
            Self::Pid => Self::Name,
            Self::Name => Self::Activity,
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Activity => "activity",
            Self::Connections => "connections",
            Self::Pid => "pid",
            Self::Name => "name",
        }
    }
}

struct App {
    core: MonitorCore,
    tab: Tab,
    quit: bool,
    last_snapshot: Option<Snapshot>,
    prev_frame: Option<DataFrame>,
    last_frame: Option<DataFrame>,
    events: Vec<Event>,
    selected: usize,
    detail: bool,
    sort: SortMode,
    search: String,
    editing_search: bool,
    search_before_edit: String,
    confirm_export: bool,
    message: String,
    last_tick: Option<i64>,
}

impl App {
    fn new(core: MonitorCore) -> Self {
        let store = core.store.clone();
        let mut events = match store.try_read_events(now_ms() - 3_600_000) {
            Ok(ev) => ev,
            Err(e) => {
                crate::log_event!(
                    Level::Warn,
                    "tui",
                    "events read failed",
                    "error" => e.to_string(),
                );
                eprintln!("netlens: events read error: {e}");
                Vec::new()
            }
        };
        events::sort_newest_first(&mut events);
        events.truncate(MAX_TUI_EVENTS);
        crate::log_event!(
            Level::Debug,
            "tui",
            "interface initialized",
            "events" => events.len(),
            "pid" => std::process::id(),
        );
        Self {
            core,
            tab: Tab::Overview,
            quit: false,
            last_snapshot: None,
            prev_frame: None,
            last_frame: None,
            events,
            selected: 0,
            detail: false,
            sort: SortMode::Activity,
            search: String::new(),
            editing_search: false,
            search_before_edit: String::new(),
            confirm_export: false,
            message: "space/p pauses collection; ? shows keys".into(),
            last_tick: None,
        }
    }

    fn paused(&self) -> bool {
        self.core.paused
    }

    fn do_tick(&mut self) {
        let t = self.core.tick(true);
        self.last_tick = Some(t.snapshot.ts_ms);
        self.prev_frame = self.last_frame.clone();
        self.last_frame = Some(t.frame.clone());
        self.last_snapshot = Some(t.snapshot);
        self.events.extend(t.events);
        events::sort_newest_first(&mut self.events);
        if self.events.len() > MAX_TUI_EVENTS {
            self.events.truncate(MAX_TUI_EVENTS);
        }
        if t.shed {
            self.message = "history budget reached: frames are being shed (limited mode)".into();
        }
        if let Some(err) = t.persistence_errors.last() {
            self.message = format!("persistence error: {err}");
        }
        self.clamp_selection();
    }

    fn process_list(&self) -> Vec<ProcFrame> {
        let mut v: Vec<ProcFrame> = self
            .last_frame
            .as_ref()
            .map(|f| f.procs.clone())
            .unwrap_or_default();
        if !self.search.is_empty() {
            let q = self.search.to_lowercase();
            v.retain(|p| p.name.to_lowercase().contains(&q) || p.pid.to_string().contains(&q));
        }
        match self.sort {
            SortMode::Activity => {
                v.sort_by(|a, b| b.activity.cmp(&a.activity).then(a.pid.cmp(&b.pid)))
            }
            SortMode::Connections => {
                v.sort_by(|a, b| b.sockets.cmp(&a.sockets).then(a.pid.cmp(&b.pid)))
            }
            SortMode::Pid => v.sort_by_key(|p| p.pid),
            SortMode::Name => v.sort_by(|a, b| {
                a.name
                    .to_lowercase()
                    .cmp(&b.name.to_lowercase())
                    .then(a.pid.cmp(&b.pid))
            }),
        }
        v
    }

    fn event_list(&self) -> Vec<Event> {
        let q = self.search.to_lowercase();
        self.events
            .iter()
            .filter(|e| {
                q.is_empty()
                    || e.title.to_lowercase().contains(&q)
                    || e.kind.to_lowercase().contains(&q)
                    || e.explanation.to_lowercase().contains(&q)
                    || e.process
                        .as_deref()
                        .is_some_and(|p| p.to_lowercase().contains(&q))
            })
            .cloned()
            .collect()
    }

    fn list_len(&self) -> usize {
        match self.tab {
            Tab::Processes => self.process_list().len(),
            Tab::Events => self.event_list().len(),
            _ => 0,
        }
    }

    fn clamp_selection(&mut self) {
        let n = self.list_len();
        if n == 0 {
            self.selected = 0;
        } else if self.selected >= n {
            self.selected = n - 1;
        }
    }

    fn move_selection(&mut self, delta: isize) {
        let n = self.list_len() as isize;
        if n <= 0 {
            return;
        }
        let cur = self.selected as isize;
        self.selected = (cur + delta).clamp(0, n - 1) as usize;
    }

    fn export_redacted(&mut self) {
        let store = self.core.store.clone();
        let now = now_ms();
        let (_, bundle) = query::build_export(&store, query::DEFAULT_QUERY_WINDOW_S, true, now);
        let export_dir = store.dir.join("exports");
        let path = next_export_path(&export_dir, now);
        let res = (|| -> io::Result<()> {
            store::ensure_private_dir(&export_dir)?;
            let body = serde_json::to_string_pretty(&bundle).map_err(io::Error::other)?;
            store::write_state_file(&path, body.as_bytes())
        })();
        self.message = match res {
            Ok(()) => {
                crate::log_event!(
                    Level::Info,
                    "tui",
                    "redacted export written",
                    "path" => path.display().to_string(),
                    "frames" => bundle.frames.len(),
                    "events" => bundle.events.len(),
                );
                format!(
                    "exported redacted bundle ({} frames, {} events) to {}",
                    bundle.frames.len(),
                    bundle.events.len(),
                    path.display()
                )
            }
            Err(e) => {
                crate::log_event!(
                    Level::Warn,
                    "tui",
                    "redacted export failed",
                    "error" => e.to_string(),
                );
                format!("export failed: {e}")
            }
        };
    }

    fn handle_key(&mut self, code: KeyCode, mods: KeyModifiers) {
        if mods.contains(KeyModifiers::CONTROL) && code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        if self.confirm_export {
            match code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    self.confirm_export = false;
                    self.export_redacted();
                }
                _ => {
                    self.confirm_export = false;
                    self.message = "export cancelled".into();
                }
            }
            return;
        }
        if self.editing_search {
            match code {
                KeyCode::Enter => {
                    self.editing_search = false;
                    self.message = if self.search.is_empty() {
                        "search cleared".into()
                    } else {
                        format!("search: {}", self.search)
                    };
                }
                KeyCode::Esc => {
                    self.editing_search = false;
                    self.search = std::mem::take(&mut self.search_before_edit);
                }
                KeyCode::Backspace => {
                    self.search.pop();
                    self.selected = 0;
                }
                KeyCode::Char(c) => {
                    self.search.push(c);
                    self.selected = 0;
                }
                _ => {}
            }
            return;
        }
        match code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('1') => self.tab = Tab::Overview,
            KeyCode::Char('2') => self.tab = Tab::Processes,
            KeyCode::Char('3') => self.tab = Tab::Events,
            KeyCode::Char('4') | KeyCode::Char('?') | KeyCode::Char('h') => self.tab = Tab::Help,
            KeyCode::Tab => {
                let next = (self.tab.index() + 1) % 4;
                self.tab = Tab::from_index(next);
                self.selected = 0;
                self.detail = false;
            }
            KeyCode::BackTab => {
                let prev = (self.tab.index() + 3) % 4;
                self.tab = Tab::from_index(prev);
                self.selected = 0;
                self.detail = false;
            }
            KeyCode::Char(' ') | KeyCode::Char('p') => {
                let now_paused = !self.core.paused;
                self.core.set_paused(now_paused);
                self.message = if now_paused {
                    "paused: collection stopped; live view frozen, heartbeat kept fresh".into()
                } else {
                    "resumed: collection active".into()
                };
            }
            KeyCode::Char('j') | KeyCode::Down => self.move_selection(1),
            KeyCode::Char('k') | KeyCode::Up => self.move_selection(-1),
            KeyCode::Char('g') | KeyCode::Home => self.selected = 0,
            KeyCode::Char('G') | KeyCode::End => {
                let n = self.list_len();
                self.selected = n.saturating_sub(1);
            }
            KeyCode::Char('/') => {
                self.editing_search = true;
                self.search_before_edit = self.search.clone();
                self.message = "search: type text, Enter apply, Esc cancel".into();
            }
            KeyCode::Esc => {
                if !self.search.is_empty() {
                    self.search.clear();
                    self.selected = 0;
                }
                self.detail = false;
            }
            KeyCode::Char('f') => {
                self.sort = self.sort.next();
                self.selected = 0;
                self.message = format!("sort: {}", self.sort.label());
            }
            KeyCode::Enter => {
                if self.tab == Tab::Processes && self.list_len() > 0 {
                    self.detail = !self.detail;
                } else if self.tab == Tab::Events && !self.search.is_empty() {
                    self.search.clear();
                    self.selected = 0;
                    self.message = "search cleared".into();
                }
            }
            KeyCode::Char('e') => {
                self.confirm_export = true;
            }
            KeyCode::Char('r') => match self.core.store.try_read_events(now_ms() - 3_600_000) {
                Ok(mut evs) => {
                    events::sort_newest_first(&mut evs);
                    evs.truncate(MAX_TUI_EVENTS);
                    self.events = evs;
                    self.message = "events reloaded from store".into();
                    self.clamp_selection();
                }
                Err(e) => {
                    crate::log_event!(
                        Level::Warn,
                        "tui",
                        "events reload failed",
                        "error" => e.to_string(),
                    );
                    self.message = format!("events read error: {e}");
                }
            },
            _ => {}
        }
    }
}

fn tab_bar(app: &App, frame: &mut Frame, area: Rect) {
    let titles: Vec<Span> = Tab::TITLES
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let style = if i == app.tab.index() {
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Gray)
            };
            Span::styled(format!(" {t} "), style)
        })
        .collect();
    let state = if app.paused() { "PAUSED" } else { "COLLECTING" };
    let state_style = if app.paused() {
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::Green)
    };
    let right = Span::styled(
        format!(
            " netlens | {state} | {}ms | pid {} ",
            app.core.cfg.interval_ms,
            std::process::id()
        ),
        state_style,
    );
    let line = Line::from({
        let mut spans = titles;
        spans.push(Span::raw(" "));
        spans.push(right);
        spans
    });
    frame.render_widget(Paragraph::new(line), area);
}

fn render_overview(app: &App, frame: &mut Frame, area: Rect) {
    let mut lines: Vec<Line> = Vec::new();
    let state = if app.paused() {
        "paused (view frozen)"
    } else {
        "collecting"
    };
    lines.push(Line::from(vec![
        Span::styled("State       : ", Style::default().fg(Color::DarkGray)),
        Span::raw(format!(
            "{state}; interval {} ms; retention {}s; history cap {} bytes{}",
            app.core.cfg.interval_ms,
            app.core.cfg.retention_s,
            app.core.cfg.max_bytes,
            if app.core.limited {
                "; LIMITED (shedding frames)"
            } else {
                ""
            }
        )),
    ]));
    if app.core.persistence_failures() > 0 {
        lines.push(Line::from(Span::styled(
            format!(
                "Persistence : {} failure(s); last: {}",
                app.core.persistence_failures(),
                app.core.last_persistence_error().unwrap_or("?")
            ),
            Style::default().fg(Color::Red),
        )));
    }
    if let Some(snap) = &app.last_snapshot {
        let c = &snap.coverage;
        lines.push(Line::from(format!(
            "Snapshot    : {} ({} sockets; {} established, {} listening, {} connecting)",
            iso_utc_from_ms(snap.ts_ms),
            snap.connections.len(),
            snap.connections
                .iter()
                .filter(|c| c.state == "established")
                .count(),
            snap.connections
                .iter()
                .filter(|c| c.state == "listen" || c.state == "unconnected")
                .count(),
            snap.connections
                .iter()
                .filter(|c| matches!(c.state.as_str(), "syn_sent" | "syn_recv" | "new_syn_recv"))
                .count(),
        )));
        lines.push(Line::from(format!(
            "Attribution : {} attributed, {} unattributed, {} ambiguous; {} denied pids of {} scanned",
            c.sockets_attributed, c.sockets_unattributed, c.sockets_ambiguous,
            c.pids_permission_denied, c.pids_scanned
        )));
        if let Some(f) = &app.last_frame {
            let mut procs: Vec<&ProcFrame> = f.procs.iter().collect();
            procs.sort_by(|a, b| b.activity.cmp(&a.activity).then(a.pid.cmp(&b.pid)));
            if !procs.is_empty() {
                let top: Vec<String> = procs
                    .iter()
                    .take(5)
                    .map(|p| format!("{} (pid {}, act {})", p.name, p.pid, p.activity))
                    .collect();
                lines.push(Line::from(format!("Top activity: {}", top.join(", "))));
            }
        }
    } else {
        lines.push(Line::from("Waiting for the first sample..."));
    }
    if let (Some(a), Some(b)) = (&app.prev_frame, &app.last_frame) {
        let dt = (b.ts_ms - a.ts_ms) as f64 / 1000.0;
        if dt > 0.0 {
            lines.push(Line::from(Span::styled(
                "Internals (rx / tx, previous interval):".to_string(),
                Style::default().fg(Color::DarkGray),
            )));
            for ib in &b.ifaces {
                if ib.name == "lo" {
                    continue;
                }
                if let Some(ia) = a.ifaces.iter().find(|x| x.name == ib.name) {
                    let rx = ib.rx_bytes.saturating_sub(ia.rx_bytes) as f64 / dt;
                    let tx = ib.tx_bytes.saturating_sub(ia.tx_bytes) as f64 / dt;
                    lines.push(Line::from(format!(
                        "  {:<12} {:>12}  {:>12}",
                        ib.name,
                        human_rate(rx),
                        human_rate(tx)
                    )));
                }
            }
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!(
            "Recent notable events ({} kept, newest first):",
            app.events.len()
        ),
        Style::default()
            .fg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    )));
    if app.events.is_empty() {
        lines.push(Line::from("  none yet"));
    }
    for e in app.events.iter().take(6) {
        lines.push(Line::from(vec![
            Span::styled(
                format!("  {} ", &e.ts[11..19.min(e.ts.len())]),
                Style::default().fg(Color::DarkGray),
            ),
            Span::styled(format!("[{:?}] ", e.severity), severity_style(e.severity)),
            Span::raw(format!("{} — {}", e.kind, e.title)),
        ]));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Privacy: no packet payloads are collected; firewall/routing are never modified. \
         Rates are interface-level; process ordering uses connection activity, not bytes.",
        Style::default().fg(Color::DarkGray),
    )));
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL).title(" Overview ")),
        area,
    );
}

fn severity_style(s: Severity) -> Style {
    match s {
        Severity::Info => Style::default().fg(Color::Gray),
        Severity::Notice => Style::default().fg(Color::Cyan),
        Severity::Attention => Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
    }
}

fn render_processes(app: &mut App, frame: &mut Frame, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(area);
    let list_area = cols[0];
    let side_area = cols[1];

    let procs = app.process_list();
    let items: Vec<ListItem> = procs
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let text = format!(
                "{:<7} {:<18} act {:>5}  sock {:>3} est {:>3} con {:>3} lis {:>3}",
                p.pid, p.name, p.activity, p.sockets, p.established, p.connecting, p.listening
            );
            let style = if i == app.selected {
                Style::default().fg(Color::Black).bg(Color::Cyan)
            } else {
                Style::default()
            };
            ListItem::new(text).style(style)
        })
        .collect();
    let title = format!(
        " Processes ({}, sort={}{}) ",
        procs.len(),
        app.sort.label(),
        if app.search.is_empty() {
            String::new()
        } else {
            format!(", filter={:?}", app.search)
        }
    );
    let list = List::new(items).block(Block::default().borders(Borders::ALL).title(title));
    frame.render_widget(list, list_area);

    // Side panel: selected process details + its live connections.
    let mut lines: Vec<Line> = Vec::new();
    if let Some(p) = procs.get(app.selected) {
        lines.push(Line::from(Span::styled(
            format!("{} (pid {})", p.name, p.pid),
            Style::default().add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(format!(
            "sockets {} | established {} | connecting {} | listening {}",
            p.sockets, p.established, p.connecting, p.listening
        )));
        lines.push(Line::from(format!(
            "activity score: {} (connection activity; not bytes)",
            p.activity
        )));
        if !p.connecting_remotes.is_empty() {
            lines.push(Line::from(Span::styled(
                format!("connecting to: {}", p.connecting_remotes.join(", ")),
                Style::default().fg(Color::Yellow),
            )));
        }
        if !p.remotes.is_empty() {
            lines.push(Line::from("remotes:"));
            for r in p.remotes.iter().take(12) {
                lines.push(Line::from(format!("  {r}")));
            }
            if p.remotes_truncated > 0 {
                lines.push(Line::from("  ... (capped)"));
            }
        }
        if app.core.persistence_failures() > 0 {
            lines.push(Line::from(Span::styled(
                format!(
                    "Persistence : {} failure(s); last: {}",
                    app.core.persistence_failures(),
                    app.core.last_persistence_error().unwrap_or("?")
                ),
                Style::default().fg(Color::Red),
            )));
        }
        if let Some(snap) = &app.last_snapshot {
            let conns: Vec<&Connection> = snap
                .connections
                .iter()
                .filter(|c| c.pid == Some(p.pid))
                .collect();
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!(
                    "live sockets ({}) from snapshot at {}:",
                    conns.len(),
                    iso_utc_from_ms(snap.ts_ms)
                ),
                Style::default().fg(Color::DarkGray),
            )));
            for c in conns.iter().take(40) {
                lines.push(Line::from(format!(
                    "  {:<5} {:<11} {} -> {}",
                    c.protocol,
                    c.state,
                    c.local,
                    c.remote.clone().unwrap_or_else(|| "-".into())
                )));
            }
            if conns.len() > 40 {
                lines.push(Line::from("  ... (more; use connections --json)"));
            }
        }
    } else {
        lines.push(Line::from(if app.last_frame.is_none() {
            "Waiting for the first sample..."
        } else {
            "No process matches the filter."
        }));
    }
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Process detail "),
        ),
        side_area,
    );
}

fn render_events(app: &mut App, frame: &mut Frame, area: Rect) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(area);
    let evs = app.event_list();
    let items: Vec<ListItem> = evs
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let style = if i == app.selected {
                Style::default().fg(Color::Black).bg(Color::Cyan)
            } else {
                Style::default()
            };
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("{} ", &e.ts[11..19.min(e.ts.len())]),
                    Style::default().fg(Color::DarkGray),
                ),
                Span::styled(format!("[{:?}] ", e.severity), severity_style(e.severity)),
                Span::raw(format!(
                    "{:<30} {} {}",
                    e.kind,
                    e.title,
                    e.process
                        .as_deref()
                        .map(|p| format!("({p})"))
                        .unwrap_or_default()
                )),
            ]))
            .style(style)
        })
        .collect();
    let title = format!(
        " Events ({} shown, source: {}{}) ",
        evs.len(),
        if app.core.store.events_path().exists() {
            "store + live"
        } else {
            "live"
        },
        if app.search.is_empty() {
            String::new()
        } else {
            format!(", filter={:?}", app.search)
        }
    );
    frame.render_widget(
        List::new(items).block(Block::default().borders(Borders::ALL).title(title)),
        rows[0],
    );

    let mut lines: Vec<Line> = Vec::new();
    if let Some(e) = evs.get(app.selected) {
        lines.push(Line::from(Span::styled(
            format!("{} — {}", e.ts, e.title),
            Style::default().add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(format!(
            "kind: {} | severity: {:?} | confidence: {} | process: {}",
            e.kind,
            e.severity,
            e.confidence,
            e.process
                .as_deref()
                .map(|p| format!(
                    "{p} (pid {})",
                    e.pid.map(|x| x.to_string()).unwrap_or_else(|| "?".into())
                ))
                .unwrap_or_else(|| "-".into())
        )));
        lines.push(Line::from(""));
        lines.push(Line::from(e.explanation.clone()));
        if !e.evidence.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "Evidence:",
                Style::default().fg(Color::DarkGray),
            )));
            for ev in &e.evidence {
                lines.push(Line::from(format!("  {}: {}", ev.label, ev.value)));
            }
        }
    } else {
        lines.push(Line::from("No notable events in the recent window."));
    }
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Event detail "),
        ),
        rows[1],
    );
}

fn render_help(frame: &mut Frame, area: Rect) {
    let lines = vec![
        Line::from(Span::styled(
            "Keys",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from("  1 / 2 / 3 / 4   switch tab (Overview, Processes, Events, Help)"),
        Line::from("  Tab / Shift-Tab cycle tabs"),
        Line::from("  j/k or arrows   move selection"),
        Line::from("  g / G           jump to top / bottom"),
        Line::from("  Enter           toggle process detail (Processes)"),
        Line::from("  f               cycle process sort: activity, connections, pid, name"),
        Line::from("  /               filter/search (Enter apply, Esc cancel)"),
        Line::from("  r               reload stored events"),
        Line::from("  space / p       pause / resume collection (view freezes, heartbeat kept)"),
        Line::from("  e               export a REDACTED bundle to <state>/exports/ (asks y/n)"),
        Line::from("  q / Ctrl-C      quit (collection stops; run `netlens monitor` for 24/7)"),
        Line::from(""),
        Line::from(Span::styled(
            "Notes",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from("  - The TUI collects locally while open and writes bounded history/events."),
        Line::from("  - Read-only agent queries (`netlens ... --json`) work without the TUI."),
        Line::from(
            "  - No packet payloads are captured; firewall/routing settings are never modified.",
        ),
        Line::from("  - Process ordering uses a connection-activity score, never bytes."),
        Line::from("  - Permission-denied processes appear as unattributed, not guessed."),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL).title(" Help ")),
        area,
    );
}

fn render_footer(app: &App, frame: &mut Frame, area: Rect) {
    let hint = if app.confirm_export {
        format!(
            "Export redacted bundle to {} ?  [y] confirm  [any other key] cancel",
            app.core.store.dir.join("exports").display()
        )
    } else if app.editing_search {
        format!("Search: {}_   (Enter apply, Esc cancel)", app.search)
    } else {
        format!(
            "q quit | 1-4 tabs | space pause | / filter | f sort | Enter detail | e export | ? help   [{}]",
            app.message
        )
    };
    let style = if app.confirm_export {
        Style::default().fg(Color::Black).bg(Color::Yellow)
    } else {
        Style::default().fg(Color::Gray)
    };
    frame.render_widget(Paragraph::new(hint).style(style), area);
}

fn draw(app: &mut App, frame: &mut Frame) {
    let area = frame.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .split(area);
    tab_bar(app, frame, chunks[0]);
    match app.tab {
        Tab::Overview => render_overview(app, frame, chunks[1]),
        Tab::Processes => render_processes(app, frame, chunks[1]),
        Tab::Events => render_events(app, frame, chunks[1]),
        Tab::Help => render_help(frame, chunks[1]),
    }
    render_footer(app, frame, chunks[2]);
    if app.confirm_export {
        let popup = Rect {
            x: area.x + area.width / 6,
            y: area.y + area.height / 2 - 1,
            width: area.width.saturating_sub(area.width / 3),
            height: 3,
        };
        frame.render_widget(Clear, popup);
        let text = format!(
            "Export a REDACTED bundle to {} ? [y] confirm, [n] cancel",
            app.core.store.dir.join("exports").display()
        );
        frame.render_widget(
            Paragraph::new(text).wrap(Wrap { trim: true }).block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Confirm export "),
            ),
            popup,
        );
    }
}

/// Pick an export filename that does not overwrite an earlier bundle from the
/// same second (or millisecond).
fn next_export_path(export_dir: &Path, now_ms: i64) -> PathBuf {
    let base = format!("netlens_export_{}", now_ms / 1000);
    let first = export_dir.join(format!("{base}.json"));
    if !first.exists() {
        return first;
    }
    for n in 1u32.. {
        let p = export_dir.join(format!("{base}_{n}.json"));
        if !p.exists() {
            return p;
        }
    }
    unreachable!("exhausted export filename suffixes")
}

pub fn run(cfg: MonitorConfig, store: Store) -> io::Result<()> {
    // Only one collector may write the shared state directory.
    let _lock = store.lock_collector()?;
    let core = MonitorCore::new(cfg, store);
    let mut app = App::new(core);
    let mut terminal = ratatui::init();
    let res = run_loop(&mut terminal, &mut app);
    ratatui::restore();
    res
}

fn run_loop(terminal: &mut ratatui::DefaultTerminal, app: &mut App) -> io::Result<()> {
    let interval = Duration::from_millis(app.core.cfg.interval_ms.max(250));
    let mut next_tick = Instant::now();
    loop {
        terminal.draw(|f| draw(app, f))?;
        let now = Instant::now();
        if now >= next_tick {
            // Paused truly stops collection/parsing; only heartbeat stays fresh.
            if app.paused() {
                if let Err(e) = app.core.write_heartbeat() {
                    app.message = format!("heartbeat persistence error: {e}");
                }
            } else {
                app.do_tick();
            }
            next_tick += interval;
            if next_tick < Instant::now() {
                next_tick = Instant::now() + interval;
            }
        }
        let wait = next_tick
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(200));
        if event::poll(wait)? {
            loop {
                match event::read()? {
                    CEvent::Key(k) if k.kind == KeyEventKind::Press => {
                        app.handle_key(k.code, k.modifiers);
                    }
                    _ => {}
                }
                if !event::poll(Duration::from_millis(0))? {
                    break;
                }
            }
        }
        if app.quit {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Frame as NetFrame;
    use crate::monitor::{MonitorConfig, MonitorCore};
    use crate::store::{self, Store};

    fn app_with_dir(tag: &str) -> (App, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "netlens-tui-test-{tag}-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::at(&dir);
        let cfg = MonitorConfig {
            interval_ms: 1000,
            retention_s: 3600,
            max_bytes: 1024 * 1024,
        };
        (App::new(MonitorCore::new(cfg, store)), dir)
    }

    fn proc(pid: u32, name: &str, activity: u32, sockets: u32) -> ProcFrame {
        ProcFrame {
            pid,
            start_time_ticks: pid as u64 * 10,
            name: name.into(),
            sockets,
            established: sockets,
            connecting: 0,
            listening: 0,
            activity,
            remotes: vec![],
            connecting_remotes: vec![],
            remotes_truncated: 0,
            connecting_remotes_truncated: 0,
            listeners_truncated: 0,
            ..Default::default()
        }
    }

    fn key(app: &mut App, c: char) {
        app.handle_key(KeyCode::Char(c), KeyModifiers::NONE);
    }

    #[test]
    fn tab_navigation_wraps_in_both_directions() {
        let (mut app, dir) = app_with_dir("tabs");
        assert_eq!(app.tab.index(), 0);
        key(&mut app, '2');
        assert_eq!(app.tab.index(), 1);
        app.handle_key(KeyCode::Tab, KeyModifiers::NONE);
        assert_eq!(app.tab.index(), 2);
        app.handle_key(KeyCode::Tab, KeyModifiers::NONE);
        assert_eq!(app.tab.index(), 3);
        app.handle_key(KeyCode::Tab, KeyModifiers::NONE);
        assert_eq!(app.tab.index(), 0);
        app.handle_key(KeyCode::BackTab, KeyModifiers::NONE);
        assert_eq!(app.tab.index(), 3);
        key(&mut app, 'q');
        assert!(app.quit);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn search_edit_apply_and_cancel() {
        let (mut app, dir) = app_with_dir("search");
        app.last_frame = Some(NetFrame {
            ts_ms: now_ms(),
            ifaces: vec![],
            procs: vec![
                proc(1, "curl", 3, 2),
                proc(2, "firefox", 9, 5),
                proc(3, "ChrOme", 1, 1),
            ],
            sockets_total: 8,
            sockets_unattributed: 0,
            sockets_ambiguous: 0,
            pids_permission_denied: 0,
            pids_truncated: false,
        });
        key(&mut app, '/');
        assert!(app.editing_search);
        for c in "chr".chars() {
            key(&mut app, c);
        }
        app.handle_key(KeyCode::Backspace, KeyModifiers::NONE);
        key(&mut app, 'r');
        assert_eq!(app.search, "chr");
        app.handle_key(KeyCode::Enter, KeyModifiers::NONE);
        assert!(!app.editing_search);
        assert_eq!(app.search, "chr");
        let names: Vec<_> = app.process_list().into_iter().map(|p| p.name).collect();
        assert_eq!(names, vec!["ChrOme"]);

        // Esc inside the editor restores the previous applied search.
        key(&mut app, '/');
        key(&mut app, 'x');
        app.handle_key(KeyCode::Esc, KeyModifiers::NONE);
        assert_eq!(app.search, "chr");

        // Esc outside editing clears the filter.
        app.handle_key(KeyCode::Esc, KeyModifiers::NONE);
        assert!(app.search.is_empty());
        assert_eq!(app.process_list().len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sort_cycle_and_selection_clamping() {
        let (mut app, dir) = app_with_dir("sort");
        app.tab = Tab::Processes;
        app.last_frame = Some(NetFrame {
            ts_ms: 0,
            ifaces: vec![],
            procs: vec![proc(9, "zed", 1, 1), proc(3, "alpha", 5, 5)],
            sockets_total: 6,
            sockets_unattributed: 0,
            sockets_ambiguous: 0,
            pids_permission_denied: 0,
            pids_truncated: false,
        });
        assert_eq!(app.sort, SortMode::Activity);
        assert_eq!(app.process_list()[0].name, "alpha");
        key(&mut app, 'f');
        assert_eq!(app.sort, SortMode::Connections);
        key(&mut app, 'f');
        assert_eq!(app.sort, SortMode::Pid);
        assert_eq!(app.process_list()[0].pid, 3);
        key(&mut app, 'f');
        assert_eq!(app.sort, SortMode::Name);
        assert_eq!(app.process_list()[0].name, "alpha");
        key(&mut app, 'f');
        assert_eq!(app.sort, SortMode::Activity);

        app.selected = 0;
        app.move_selection(99);
        assert_eq!(app.selected, 1);
        app.move_selection(-99);
        assert_eq!(app.selected, 0);
        key(&mut app, 'G');
        assert_eq!(app.selected, 1);
        key(&mut app, 'g');
        assert_eq!(app.selected, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pause_toggles_collection_and_keeps_heartbeat() {
        let (mut app, dir) = app_with_dir("pause");
        assert!(!app.paused());
        key(&mut app, ' ');
        assert!(app.paused());
        let hb = app.core.store.read_heartbeat().expect("heartbeat written");
        assert!(hb.paused);
        key(&mut app, 'p');
        assert!(!app.paused());
        let hb = app.core.store.read_heartbeat().unwrap();
        assert!(!hb.paused);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_confirm_writes_only_redacted_bundle() {
        let (mut app, dir) = app_with_dir("export");
        // Seed one stored frame with a literal endpoint.
        let mut p = proc(42, "curl", 2, 1);
        p.remotes = vec!["203.0.113.7:443".into()];
        app.core
            .store
            .append_frame(&NetFrame {
                ts_ms: now_ms() - 1000,
                ifaces: vec![],
                procs: vec![p],
                sockets_total: 1,
                sockets_unattributed: 0,
                sockets_ambiguous: 0,
                pids_permission_denied: 0,
                pids_truncated: false,
            })
            .unwrap();

        // Cancellation writes nothing.
        key(&mut app, 'e');
        assert!(app.confirm_export);
        key(&mut app, 'n');
        assert!(!app.confirm_export);
        assert!(!dir.join("exports").exists());

        // Confirmation writes a redacted bundle and reports the path.
        key(&mut app, 'e');
        key(&mut app, 'y');
        assert!(!app.confirm_export);
        assert!(
            app.message.starts_with("exported redacted bundle"),
            "{}",
            app.message
        );
        let exports = dir.join("exports");
        let entries: Vec<_> = std::fs::read_dir(&exports)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(entries.len(), 1);
        let body = std::fs::read_to_string(entries[0].path()).unwrap();
        assert!(!body.contains("203.0.113.7"), "raw endpoint leaked: {body}");
        assert!(body.contains("redacted:public"));
        assert!(body.contains("\"redact_destinations\": true"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ctrl_c_quits_from_any_state() {
        let (mut app, dir) = app_with_dir("ctrlc");
        app.editing_search = true;
        app.handle_key(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert!(app.quit);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn repeated_exports_never_overwrite_same_second() {
        let (mut app, dir) = app_with_dir("export-collide");
        let now = now_ms();
        let exports = dir.join("exports");
        store::ensure_private_dir(&exports).unwrap();
        let p1 = next_export_path(&exports, now);
        store::write_private_file(&p1, b"{}").unwrap();
        let p2 = next_export_path(&exports, now + 100);
        assert_ne!(p1, p2);
        std::fs::remove_file(&p1).unwrap();
        // Two confirmed exports in the same run must produce two files.
        key(&mut app, 'e');
        key(&mut app, 'y');
        key(&mut app, 'e');
        key(&mut app, 'y');
        let count = std::fs::read_dir(dir.join("exports"))
            .unwrap()
            .filter_map(|e| e.ok())
            .count();
        assert_eq!(count, 2, "{}", app.message);
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(dir.join("exports"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(mode, 0o700);
        for e in std::fs::read_dir(dir.join("exports")).unwrap().flatten() {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(e.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    fn render_text(app: &mut App, width: u16, height: u16) -> String {
        let mut term =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(width, height)).unwrap();
        term.draw(|f| draw(app, f)).unwrap();
        term.backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect::<String>()
    }

    #[test]
    fn all_tabs_and_export_popup_render_seeded_state() {
        let (mut app, dir) = app_with_dir("render-tabs");
        let now = now_ms();
        let mut p = proc(321, "curl", 6, 2);
        p.remotes = vec!["198.51.100.9:443".into()];
        let snap = Snapshot {
            ts_ms: now,
            ifaces: vec![IfaceSample {
                name: "eth0".into(),
                rx_bytes: 10,
                tx_bytes: 20,
            }],
            connections: vec![],
            processes: vec![ProcInfo {
                pid: 321,
                start_time_ticks: 3210,
                name: "curl".into(),
                sockets: 2,
                established: 2,
                connecting: 0,
                listening: 0,
                activity: 6,
                remotes: vec!["198.51.100.9:443".into()],
                connecting_remotes: vec![],
                remotes_truncated: false,
                connecting_remotes_truncated: false,
                listeners_truncated: false,
                ..Default::default()
            }],
            coverage: Coverage {
                sockets_total: 2,
                sockets_attributed: 2,
                ..Coverage::default()
            },
        };
        app.last_snapshot = Some(snap);
        app.last_frame = Some(NetFrame {
            ts_ms: now,
            ifaces: vec![IfaceSample {
                name: "lo".into(),
                rx_bytes: 1,
                tx_bytes: 2,
            }],
            procs: vec![p],
            sockets_total: 2,
            sockets_unattributed: 0,
            sockets_ambiguous: 0,
            pids_permission_denied: 0,
            pids_truncated: false,
        });
        app.events = vec![Event {
            ts_ms: now,
            ts: iso_utc_from_ms(now),
            kind: "traffic_spike".into(),
            severity: Severity::Notice,
            pid: None,
            start_time_ticks: None,
            process: None,
            title: "Traffic on eth0 rose sharply".into(),
            explanation: "test explanation".into(),
            evidence: vec![],
            confidence: "low".into(),
        }];
        for (tab, needle) in [
            (Tab::Overview, "Top activity: curl (pid 321, act 6)"),
            (Tab::Processes, "curl"),
            (Tab::Events, "Traffic on eth0 rose sharply"),
            (Tab::Help, "Keys"),
        ] {
            app.tab = tab;
            let text = render_text(&mut app, 120, 40);
            assert!(
                text.contains(needle),
                "tab {:?} missing {:?}",
                tab.index(),
                needle
            );
        }
        app.tab = Tab::Processes;
        app.detail = true;
        app.selected = 0;
        let detail = render_text(&mut app, 120, 40);
        assert!(detail.contains("Process detail"));
        assert!(detail.contains("198.51.100.9:443"));

        app.confirm_export = true;
        let popup = render_text(&mut app, 120, 40);
        assert!(popup.contains("Confirm export"));
        assert!(popup.contains("REDACTED"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
