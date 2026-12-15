pub mod chat;
pub mod dashboard;
pub mod fullscreen;
pub mod modals;
pub mod settings;
pub mod theme;
pub mod views;

pub use fullscreen::FullscreenController;

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use chrono::Utc;
use crossterm::event::{
    KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::layout::{Alignment, Constraint, Direction as LayoutDirection, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph, TableState};
use ratatui::Frame;

use crate::config::{
    run_machine_discovery, DefaultScrollSpeed, MachineDiscovery, PortableSettings,
    SETTINGS_FILENAME,
};
use crate::types::{
    AiChatResponse, AiEngineState, AppSnapshot, ChatMessage, ChatRole, EndpointRecord,
    ExportItemTarget, ExportListTarget, McpServerState, NetworkError, QueueItem, TrafficEvent,
    TrustVerdict, UserAction,
};
use crate::ui::modals::DetailTarget;
use crate::ui::views::{EndpointSort, QueueFilter, QueueSort};

/// High-level command returned from UI input handlers to the main event loop.
#[derive(Debug, Clone)]
pub enum UiCommand {
    None,
    Quit,
    ToggleFullscreen,
    Action(UserAction),
    SendChat {
        request_id: u64,
        prompt: String,
        history: Vec<(ChatRole, String)>,
        focused_summary: Option<String>,
    },
    ApplySettings(PortableSettings),
    RelaunchAsAdmin(PortableSettings),
}

/// Active workspace tab in the NetWatch TUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Dashboard,
    ThreatQueue,
    Origins,
    Destinations,
    Errors,
    LiveStream,
    AiChat,
    Settings,
}

impl ActiveTab {
    const ALL: [ActiveTab; 8] = [
        ActiveTab::Dashboard,
        ActiveTab::ThreatQueue,
        ActiveTab::Origins,
        ActiveTab::Destinations,
        ActiveTab::Errors,
        ActiveTab::LiveStream,
        ActiveTab::AiChat,
        ActiveTab::Settings,
    ];

    pub fn next(self) -> Self {
        let idx = Self::ALL.iter().position(|&t| t == self).unwrap_or(0);
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        let idx = Self::ALL.iter().position(|&t| t == self).unwrap_or(0);
        Self::ALL[(idx + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

/// Selectable navigation scroll speed multiplier (toggled via `S`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrollSpeed {
    Normal,
    Fast,
    Turbo,
}

impl ScrollSpeed {
    pub fn next(self) -> Self {
        match self {
            ScrollSpeed::Normal => ScrollSpeed::Fast,
            ScrollSpeed::Fast => ScrollSpeed::Turbo,
            ScrollSpeed::Turbo => ScrollSpeed::Normal,
        }
    }

    /// Base lines/rows moved per navigation step.
    pub fn step(self) -> isize {
        match self {
            ScrollSpeed::Normal => 1,
            ScrollSpeed::Fast => 5,
            ScrollSpeed::Turbo => 10,
        }
    }

    /// Boosted lines/rows moved when holding `Shift` / `Ctrl` with arrows/wheel or pressing `J` / `K`.
    pub fn boosted_step(self) -> isize {
        match self {
            ScrollSpeed::Normal => 5,
            ScrollSpeed::Fast => 10,
            ScrollSpeed::Turbo => 20,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ScrollSpeed::Normal => "1x",
            ScrollSpeed::Fast => "5x",
            ScrollSpeed::Turbo => "10x",
        }
    }
}

impl From<DefaultScrollSpeed> for ScrollSpeed {
    fn from(v: DefaultScrollSpeed) -> Self {
        match v {
            DefaultScrollSpeed::Normal => ScrollSpeed::Normal,
            DefaultScrollSpeed::Fast => ScrollSpeed::Fast,
            DefaultScrollSpeed::Turbo => ScrollSpeed::Turbo,
        }
    }
}

struct ToastNotification {
    message: String,
    created_at: Instant,
    duration: Duration,
}

/// Persistent high-visibility threat alert banner shown across all tabs when a Threat is active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreatAlertBanner {
    pub queue_id: Option<u64>,
    pub is_preview: bool,
    pub remote: String,
    pub process: String,
    pub risk_score: u8,
    pub category: String,
    pub total_threats: usize,
}

/// Mutable presentation & interaction state for the NetWatch terminal UI.
pub struct UiState {
    pub active_tab: ActiveTab,
    pub queue_filter: QueueFilter,
    pub queue_sort: QueueSort,
    pub origins_sort: EndpointSort,
    pub destinations_sort: EndpointSort,
    pub search_active: bool,
    pub search_query: String,
    pub stream_paused: bool,
    pub stream_manual_paused: bool,
    pub stream_scroll_locked: bool,
    dashboard_feed_scroll: usize,
    pub dashboard_feed_filter: dashboard::DashboardFeedFilter,
    frozen_dashboard_feed: Option<Vec<dashboard::DashboardFeedRow>>,
    frozen_queue: Option<Vec<QueueItem>>,
    frozen_queue_verified_ids: Vec<u64>,
    frozen_origins: Option<Vec<EndpointRecord>>,
    frozen_destinations: Option<Vec<EndpointRecord>>,
    frozen_errors: Option<Vec<NetworkError>>,
    frozen_stream: Option<Vec<TrafficEvent>>,
    pub show_detail_modal: bool,
    pub show_help_modal: bool,
    pub is_fullscreen: bool,
    pub scroll_speed: ScrollSpeed,
    detail_scroll: u16,
    queue_table: TableState,
    origins_table: TableState,
    destinations_table: TableState,
    errors_table: TableState,
    stream_table: TableState,
    toast: Option<ToastNotification>,
    // Unmistakable Threat Alert banner & bell notification state
    pub active_threat_alert: Option<ThreatAlertBanner>,
    seen_threat_ids: HashSet<u64>,
    pending_alert_beep: bool,
    threat_alert_area: Option<Rect>,
    tab_hitboxes: Vec<(Rect, ActiveTab)>,
    table_body_area: Rect,
    dashboard_feed_height: u16,
    last_viewport_height: u16,
    // Interactive AI Chat state
    pub chat_messages: Vec<ChatMessage>,
    pub chat_input: String,
    pub chat_cursor: usize,
    pub chat_input_focused: bool,
    pub chat_in_flight: bool,
    pub chat_unread: bool,
    pub chat_focused_context: Option<String>,
    chat_scroll_from_bottom: u16,
    chat_max_scroll: u16,
    chat_pinned_scroll_top: Option<u16>,
    chat_new_below: bool,
    chat_next_msg_id: u64,
    chat_next_request_id: u64,
    anim_frame: u64,
    chat_layout: chat::ChatLayoutAreas,
    // Interactive Portable Settings state (Tab [8])
    pub settings_saved: PortableSettings,
    pub settings_draft: PortableSettings,
    pub settings_path: PathBuf,
    pub settings_base_dir: PathBuf,
    pub settings_is_admin: bool,
    pub settings_discovery: MachineDiscovery,
    pub settings_discovery_done: bool,
    pub settings_selected: usize,
    settings_scroll: usize,
    pub settings_editing: bool,
    pub settings_edit_buf: String,
    pub settings_edit_cursor: usize,
    settings_layout: settings::SettingsLayoutAreas,
}

impl Default for UiState {
    fn default() -> Self {
        Self::new()
    }
}

impl UiState {
    pub fn new() -> Self {
        let mut queue_table = TableState::default();
        queue_table.select(Some(0));
        let mut origins_table = TableState::default();
        origins_table.select(Some(0));
        let mut destinations_table = TableState::default();
        destinations_table.select(Some(0));
        let mut errors_table = TableState::default();
        errors_table.select(Some(0));
        let mut stream_table = TableState::default();
        stream_table.select(Some(0));

        Self {
            active_tab: ActiveTab::Dashboard,
            queue_filter: QueueFilter::All,
            queue_sort: QueueSort::Risk,
            origins_sort: EndpointSort::Risk,
            destinations_sort: EndpointSort::Risk,
            search_active: false,
            search_query: String::new(),
            stream_paused: false,
            stream_manual_paused: false,
            stream_scroll_locked: false,
            dashboard_feed_scroll: 0,
            dashboard_feed_filter: dashboard::DashboardFeedFilter::All,
            frozen_dashboard_feed: None,
            frozen_queue: None,
            frozen_queue_verified_ids: Vec::new(),
            frozen_origins: None,
            frozen_destinations: None,
            frozen_errors: None,
            frozen_stream: None,
            show_detail_modal: false,
            show_help_modal: false,
            is_fullscreen: false,
            scroll_speed: ScrollSpeed::Normal,
            detail_scroll: 0,
            queue_table,
            origins_table,
            destinations_table,
            errors_table,
            stream_table,
            toast: None,
            active_threat_alert: None,
            seen_threat_ids: HashSet::new(),
            pending_alert_beep: false,
            threat_alert_area: None,
            tab_hitboxes: Vec::new(),
            table_body_area: Rect::default(),
            dashboard_feed_height: 0,
            last_viewport_height: 0,
            chat_messages: Vec::new(),
            chat_input: String::new(),
            chat_cursor: 0,
            chat_input_focused: false,
            chat_in_flight: false,
            chat_unread: false,
            chat_focused_context: None,
            chat_scroll_from_bottom: 0,
            chat_max_scroll: 0,
            chat_pinned_scroll_top: None,
            chat_new_below: false,
            chat_next_msg_id: 1,
            chat_next_request_id: 1,
            anim_frame: 0,
            chat_layout: chat::ChatLayoutAreas::default(),
            settings_saved: PortableSettings::default(),
            settings_draft: PortableSettings::default(),
            settings_path: PathBuf::from(SETTINGS_FILENAME),
            settings_base_dir: PathBuf::from("."),
            settings_is_admin: false,
            settings_discovery: MachineDiscovery::default(),
            settings_discovery_done: false,
            settings_selected: 0,
            settings_scroll: 0,
            settings_editing: false,
            settings_edit_buf: String::new(),
            settings_edit_cursor: 0,
            settings_layout: settings::SettingsLayoutAreas::default(),
        }
    }

    /// Initialize persisted portable settings, paths, privilege state, and default scroll speed.
    pub fn init_settings(
        &mut self,
        mut settings: PortableSettings,
        settings_path: PathBuf,
        base_dir: PathBuf,
        is_admin: bool,
    ) {
        settings.sanitize();
        self.scroll_speed = ScrollSpeed::from(settings.default_scroll_speed);
        self.settings_saved = settings.clone();
        self.settings_draft = settings;
        self.settings_path = settings_path;
        self.settings_base_dir = base_dir;
        self.settings_is_admin = is_admin;
        self.settings_editing = false;
        self.settings_edit_buf.clear();
        self.settings_edit_cursor = 0;
    }

    /// Synchronize saved & draft settings after persisting changes to disk, clearing the dirty pill.
    pub fn sync_saved_settings(&mut self, mut settings: PortableSettings) {
        settings.sanitize();
        self.scroll_speed = ScrollSpeed::from(settings.default_scroll_speed);
        self.settings_saved = settings.clone();
        self.settings_draft = settings;
        self.settings_editing = false;
        self.settings_edit_buf.clear();
        self.settings_edit_cursor = 0;
    }

    /// Inject precomputed or mocked machine auto-discovery results (avoids subprocesses in tests).
    pub fn set_machine_discovery(&mut self, discovery: MachineDiscovery) {
        self.settings_discovery = discovery;
        self.settings_discovery_done = true;
    }

    /// True when the Settings draft differs from the last saved `PortableSettings`.
    pub fn settings_is_dirty(&self) -> bool {
        self.settings_draft != self.settings_saved
    }

    /// True whenever Live Stream updates are frozen (either manually paused via `Space`
    /// or automatically scroll-locked by scrolling away from row 0).
    pub fn stream_is_frozen(&self) -> bool {
        self.stream_manual_paused || self.stream_scroll_locked
    }

    /// Display a temporary confirmation banner in the UI.
    pub fn set_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some(ToastNotification {
            message: msg.into(),
            created_at: Instant::now(),
            duration: Duration::from_secs(4),
        });
    }

    /// Synchronize the UI full-screen badge indicator with the window controller.
    pub fn set_fullscreen(&mut self, active: bool) {
        self.is_fullscreen = active;
    }

    /// Synchronize active Threat Alert banner and bell trigger with the latest snapshot.
    pub fn sync_threat_alerts(&mut self, snapshot: &AppSnapshot) {
        let threats: Vec<&QueueItem> = snapshot
            .queue
            .iter()
            .filter(|item| item.verdict == TrustVerdict::Threat)
            .collect();

        if threats.is_empty() {
            if self
                .active_threat_alert
                .as_ref()
                .map(|b| !b.is_preview)
                .unwrap_or(false)
            {
                self.active_threat_alert = None;
            }
            return;
        }

        let total_threats = threats.len();
        if let Some(banner) = self.active_threat_alert.as_mut() {
            if !banner.is_preview {
                banner.total_threats = total_threats;
            }
        }

        let new_threats: Vec<&QueueItem> = threats
            .iter()
            .copied()
            .filter(|item| !self.seen_threat_ids.contains(&item.id))
            .collect();

        if !new_threats.is_empty() {
            for item in &threats {
                self.seen_threat_ids.insert(item.id);
            }
            if let Some(top) = new_threats.into_iter().max_by(|a, b| {
                a.risk_score
                    .cmp(&b.risk_score)
                    .then_with(|| a.last_seen.cmp(&b.last_seen))
                    .then_with(|| b.id.cmp(&a.id))
            }) {
                let remote = match top.hostname.as_deref().filter(|h| !h.is_empty()) {
                    Some(h) => format!("{}:{}", h, top.key.remote_port),
                    None => format!("{}:{}", top.key.remote_ip, top.key.remote_port),
                };
                let process = top
                    .process
                    .as_ref()
                    .map(|p| p.name.clone())
                    .unwrap_or_else(|| "unknown".to_string());
                let category = top
                    .ai_assessment
                    .as_ref()
                    .map(|a| a.category.clone())
                    .or_else(|| top.heuristic_reasons.first().cloned())
                    .unwrap_or_else(|| "High-Risk Threat".to_string());

                self.active_threat_alert = Some(ThreatAlertBanner {
                    queue_id: Some(top.id),
                    is_preview: false,
                    remote,
                    process,
                    risk_score: top.risk_score,
                    category,
                    total_threats,
                });
                self.pending_alert_beep = true;
            }
        }
    }

    /// Consume and return whether a Threat Alert bell chime should be emitted on this tick.
    pub fn take_pending_alert_beep(&mut self) -> bool {
        std::mem::replace(&mut self.pending_alert_beep, false)
    }

    /// Trigger a clearly labeled `[PREVIEW]` Threat Alert banner + bell chime from Settings (`[T]`).
    pub fn trigger_preview_threat_alert(&mut self) {
        self.active_threat_alert = Some(ThreatAlertBanner {
            queue_id: None,
            is_preview: true,
            remote: "203.0.113.66:4444".to_string(),
            process: "preview-test.exe".to_string(),
            risk_score: 95,
            category: "Simulated C2 Beacon".to_string(),
            total_threats: 1,
        });
        self.pending_alert_beep = true;
        let sound_note = if self.settings_draft.alert_sound_on_threat {
            "bell enabled"
        } else {
            "bell muted in Settings"
        };
        self.set_toast(format!(
            "Preview Threat Alert triggered ({}) — press [Esc] or [!] to dismiss",
            sound_note
        ));
    }

    /// Handle an asynchronous reply from the local AI engine for an interactive chat query.
    pub fn on_chat_response(&mut self, resp: AiChatResponse) {
        self.chat_in_flight = false;

        let (role, content, tools_used) = match resp.reply {
            Ok(text) => {
                let trimmed = text.trim();
                let body = if trimmed.is_empty() {
                    "(empty response from local model)".to_string()
                } else {
                    trimmed.to_string()
                };
                (ChatRole::Assistant, body, resp.tools_used)
            }
            Err(err) => (ChatRole::System, err, Vec::new()),
        };

        let msg_id = self.next_chat_msg_id();
        self.chat_messages.push(ChatMessage {
            id: msg_id,
            timestamp: Utc::now(),
            role,
            content,
            latency_ms: Some(resp.latency_ms),
            model_name: Some(resp.model_name),
            tools_used,
            attached_item: None,
        });

        // Preserve user's scroll position when scrolled up reading earlier messages;
        // auto-scroll only when already pinned at the live bottom (`chat_scroll_from_bottom == 0`).
        if self.chat_scroll_from_bottom > 0 {
            if self.chat_pinned_scroll_top.is_none() {
                let scroll_top = self
                    .chat_max_scroll
                    .saturating_sub(self.chat_scroll_from_bottom);
                self.chat_pinned_scroll_top = Some(scroll_top);
            }
            self.chat_new_below = true;
        } else {
            self.chat_scroll_from_bottom = 0;
            self.chat_pinned_scroll_top = None;
            self.chat_new_below = false;
        }

        if self.active_tab != ActiveTab::AiChat {
            self.chat_unread = true;
            self.set_toast("AI Chat replied — press [7] to view");
        }
    }

    /// Periodic tick hook to expire old toast notifications and advance lightweight animations.
    pub fn tick(&mut self) {
        if let Some(toast) = &self.toast {
            if toast.created_at.elapsed() >= toast.duration {
                self.toast = None;
            }
        }
        self.anim_frame = self.anim_frame.wrapping_add(1);
    }

    /// Handle a keyboard event against the latest catalog snapshot.
    pub fn handle_key(&mut self, key: KeyEvent, snapshot: &AppSnapshot) -> UiCommand {
        // On Windows, crossterm delivers Release events in addition to Press/Repeat.
        if key.kind == KeyEventKind::Release {
            return UiCommand::None;
        }

        // Ctrl+C always quits cleanly.
        if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c' | 'C'))
        {
            return UiCommand::Quit;
        }

        // F11 always toggles full-screen mode from anywhere (modals, search & AI Chat INSERT).
        if matches!(key.code, KeyCode::F(11)) {
            if key.kind == KeyEventKind::Repeat {
                return UiCommand::None;
            }
            return UiCommand::ToggleFullscreen;
        }

        // 1. Live search input mode captures characters (including 'q').
        if self.search_active {
            match key.code {
                KeyCode::Esc => {
                    self.search_active = false;
                    self.search_query.clear();
                    self.reset_active_selection();
                }
                KeyCode::Enter => {
                    self.search_active = false;
                }
                KeyCode::Backspace => {
                    self.search_query.pop();
                    self.reset_active_selection();
                }
                KeyCode::Char(c)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    self.search_query.push(c);
                    self.reset_active_selection();
                }
                _ => {}
            }
            return UiCommand::None;
        }

        // 1b. Settings inline text edit mode captures all typing & editing keys cleanly.
        if self.active_tab == ActiveTab::Settings && self.settings_editing {
            let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
            let alt = key.modifiers.contains(KeyModifiers::ALT);

            match key.code {
                KeyCode::Esc => {
                    self.cancel_settings_edit();
                }
                KeyCode::Enter => {
                    self.commit_settings_edit();
                }
                KeyCode::Char('u' | 'U') if ctrl => {
                    self.settings_edit_buf.clear();
                    self.settings_edit_cursor = 0;
                }
                KeyCode::Left => {
                    self.settings_edit_cursor = self.settings_edit_cursor.saturating_sub(1);
                }
                KeyCode::Right => {
                    let len = self.settings_edit_buf.chars().count();
                    self.settings_edit_cursor = (self.settings_edit_cursor + 1).min(len);
                }
                KeyCode::Home => {
                    self.settings_edit_cursor = 0;
                }
                KeyCode::End => {
                    self.settings_edit_cursor = self.settings_edit_buf.chars().count();
                }
                KeyCode::Backspace => {
                    self.settings_edit_backspace();
                }
                KeyCode::Delete => {
                    self.settings_edit_delete();
                }
                KeyCode::Char(c) if !ctrl && !alt => {
                    self.settings_edit_insert_char(c);
                }
                _ => {}
            }
            return UiCommand::None;
        }

        // F10 jumps straight to [8] Settings from anywhere outside text-editing modes.
        if matches!(key.code, KeyCode::F(10))
            && !(self.active_tab == ActiveTab::AiChat && self.chat_input_focused)
        {
            if key.kind == KeyEventKind::Repeat {
                return UiCommand::None;
            }
            self.show_help_modal = false;
            self.show_detail_modal = false;
            self.detail_scroll = 0;
            self.switch_tab(ActiveTab::Settings);
            return UiCommand::None;
        }

        // 2. Help cheatsheet modal.
        if self.show_help_modal {
            match key.code {
                KeyCode::Char('q') => return UiCommand::Quit,
                KeyCode::Esc | KeyCode::Char('?') | KeyCode::Enter => {
                    self.show_help_modal = false;
                }
                _ => {}
            }
            return UiCommand::None;
        }

        // 3. Full Detail Inspector modal.
        if self.show_detail_modal {
            match key.code {
                KeyCode::Char('q') => return UiCommand::Quit,
                KeyCode::Esc | KeyCode::Enter => {
                    self.show_detail_modal = false;
                    self.detail_scroll = 0;
                }
                KeyCode::Char('?') => {
                    self.show_help_modal = true;
                }
                KeyCode::Char('S') => {
                    self.cycle_scroll_speed();
                }
                KeyCode::Char('J') => {
                    let step = self.scroll_speed.boosted_step() as u16;
                    self.detail_scroll = self.detail_scroll.saturating_add(step);
                }
                KeyCode::Char('K') => {
                    let step = self.scroll_speed.boosted_step() as u16;
                    self.detail_scroll = self.detail_scroll.saturating_sub(step);
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    let step = self.effective_scroll_step(key.modifiers) as u16;
                    self.detail_scroll = self.detail_scroll.saturating_add(step);
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    let step = self.effective_scroll_step(key.modifiers) as u16;
                    self.detail_scroll = self.detail_scroll.saturating_sub(step);
                }
                KeyCode::PageDown => {
                    let step = self.detail_page_step();
                    self.detail_scroll = self.detail_scroll.saturating_add(step);
                }
                KeyCode::PageUp => {
                    let step = self.detail_page_step();
                    self.detail_scroll = self.detail_scroll.saturating_sub(step);
                }
                KeyCode::Char('v') => {
                    if matches!(self.active_tab, ActiveTab::Origins | ActiveTab::Destinations) {
                        return self.dispatch_endpoint_action(snapshot, EndpointActionKind::ToggleVerify);
                    }
                    return self.dispatch_queue_action(snapshot, QueueActionKind::Verify);
                }
                KeyCode::Char('f') => {
                    if matches!(self.active_tab, ActiveTab::Origins | ActiveTab::Destinations) {
                        return self.dispatch_endpoint_action(snapshot, EndpointActionKind::ToggleFlag);
                    }
                    return self.dispatch_queue_action(snapshot, QueueActionKind::Flag);
                }
                KeyCode::Char('d') => return self.dispatch_queue_action(snapshot, QueueActionKind::Dismiss),
                KeyCode::Char('u') => {
                    if matches!(self.active_tab, ActiveTab::Origins | ActiveTab::Destinations) {
                        return self.dispatch_endpoint_action(snapshot, EndpointActionKind::Revert);
                    }
                    return self.dispatch_queue_action(snapshot, QueueActionKind::Revert);
                }
                KeyCode::Char('a') => return self.dispatch_queue_action(snapshot, QueueActionKind::Reassess),
                KeyCode::Char('p') if self.active_tab == ActiveTab::LiveStream => {
                    return self.dispatch_promote_stream(snapshot);
                }
                KeyCode::Char('m') => {
                    self.attach_selected_item_to_chat(snapshot);
                    return UiCommand::None;
                }
                KeyCode::Char('x') => {
                    return self.dispatch_export_selected_item(snapshot);
                }
                KeyCode::Char('e') => {
                    return self.dispatch_export_active_list();
                }
                KeyCode::Char('E') => {
                    return self.dispatch_export_all_lists();
                }
                _ => {}
            }
            return UiCommand::None;
        }

        // 4. AI Chat Tab — INSERT mode captures all typing & editing keys cleanly.
        if self.active_tab == ActiveTab::AiChat && self.chat_input_focused {
            let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
            let alt = key.modifiers.contains(KeyModifiers::ALT);

            match key.code {
                KeyCode::Esc => {
                    self.chat_input_focused = false;
                }
                KeyCode::Tab => {
                    self.switch_tab(self.active_tab.next());
                }
                KeyCode::BackTab => {
                    self.switch_tab(self.active_tab.prev());
                }
                KeyCode::Enter => {
                    return self.submit_chat_input();
                }
                KeyCode::F(1) => return self.submit_quick_prompt(0),
                KeyCode::F(2) => return self.submit_quick_prompt(1),
                KeyCode::F(3) => return self.submit_quick_prompt(2),
                KeyCode::F(4) => return self.submit_quick_prompt(3),
                KeyCode::Char('l' | 'L') if ctrl => {
                    self.clear_chat_history();
                }
                KeyCode::Char('x' | 'X') if ctrl => {
                    self.detach_chat_context();
                }
                KeyCode::Char('u' | 'U') if ctrl => {
                    self.chat_input.clear();
                    self.chat_cursor = 0;
                }
                KeyCode::Up => {
                    let step = self.effective_scroll_step(key.modifiers) as u16;
                    self.scroll_chat_up(step);
                }
                KeyCode::Down => {
                    let step = self.effective_scroll_step(key.modifiers) as u16;
                    self.scroll_chat_down(step);
                }
                KeyCode::PageUp => {
                    let step = self.chat_page_step();
                    self.scroll_chat_up(step);
                }
                KeyCode::PageDown => {
                    let step = self.chat_page_step();
                    self.scroll_chat_down(step);
                }
                KeyCode::Left => {
                    self.chat_cursor = self.chat_cursor.saturating_sub(1);
                }
                KeyCode::Right => {
                    let len = self.chat_input.chars().count();
                    self.chat_cursor = (self.chat_cursor + 1).min(len);
                }
                KeyCode::Home => {
                    self.chat_cursor = 0;
                }
                KeyCode::End => {
                    self.chat_cursor = self.chat_input.chars().count();
                }
                KeyCode::Backspace => {
                    self.chat_backspace();
                }
                KeyCode::Delete => {
                    self.chat_delete();
                }
                KeyCode::Char(c) if !ctrl && !alt => {
                    self.chat_insert_char(c);
                }
                _ => {}
            }
            return UiCommand::None;
        }

        // 5. AI Chat Tab — NAV mode (transcript scrolling, quick prompts, re-entering INSERT).
        if self.active_tab == ActiveTab::AiChat && !self.chat_input_focused {
            let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
            match key.code {
                KeyCode::Char('i') | KeyCode::Enter => {
                    self.chat_input_focused = true;
                    return UiCommand::None;
                }
                KeyCode::F(1) => return self.submit_quick_prompt(0),
                KeyCode::F(2) => return self.submit_quick_prompt(1),
                KeyCode::F(3) => return self.submit_quick_prompt(2),
                KeyCode::F(4) => return self.submit_quick_prompt(3),
                KeyCode::Char('l' | 'L') if ctrl => {
                    self.clear_chat_history();
                    return UiCommand::None;
                }
                KeyCode::Char('x' | 'X') if ctrl => {
                    self.detach_chat_context();
                    return UiCommand::None;
                }
                KeyCode::Char('S') => {
                    self.cycle_scroll_speed();
                    return UiCommand::None;
                }
                KeyCode::Char('J') => {
                    let step = self.scroll_speed.boosted_step() as u16;
                    self.scroll_chat_down(step);
                    return UiCommand::None;
                }
                KeyCode::Char('K') => {
                    let step = self.scroll_speed.boosted_step() as u16;
                    self.scroll_chat_up(step);
                    return UiCommand::None;
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    let step = self.effective_scroll_step(key.modifiers) as u16;
                    self.scroll_chat_down(step);
                    return UiCommand::None;
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    let step = self.effective_scroll_step(key.modifiers) as u16;
                    self.scroll_chat_up(step);
                    return UiCommand::None;
                }
                KeyCode::PageDown => {
                    let step = self.chat_page_step();
                    self.scroll_chat_down(step);
                    return UiCommand::None;
                }
                KeyCode::PageUp => {
                    let step = self.chat_page_step();
                    self.scroll_chat_up(step);
                    return UiCommand::None;
                }
                KeyCode::Char('g') | KeyCode::Home => {
                    self.chat_scroll_from_bottom = self.chat_max_scroll;
                    self.chat_pinned_scroll_top = Some(0);
                    return UiCommand::None;
                }
                KeyCode::Char('G') | KeyCode::End => {
                    self.chat_scroll_from_bottom = 0;
                    self.chat_pinned_scroll_top = None;
                    self.chat_new_below = false;
                    return UiCommand::None;
                }
                KeyCode::Char('/') => {
                    return UiCommand::None;
                }
                _ => {}
            }
        }

        // 5b. Portable Settings Tab — browse mode (toggling, cycling, saving, discovery, elevation).
        if self.active_tab == ActiveTab::Settings && !self.settings_editing {
            let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
            let alt = key.modifiers.contains(KeyModifiers::ALT);
            match key.code {
                KeyCode::Char('s' | 'S') if ctrl => {
                    return self.dispatch_apply_settings();
                }
                KeyCode::Char('w') if !ctrl && !alt => {
                    return self.dispatch_apply_settings();
                }
                KeyCode::Char('d') if !ctrl && !alt => {
                    self.run_settings_discovery(true);
                    return UiCommand::None;
                }
                KeyCode::Char('R') if !ctrl && !alt => {
                    self.reset_settings_to_defaults();
                    return UiCommand::None;
                }
                KeyCode::Char('u') if !ctrl && !alt => {
                    self.revert_settings_draft();
                    return UiCommand::None;
                }
                KeyCode::Char('A') if !ctrl && !alt => {
                    return self.dispatch_relaunch_admin();
                }
                KeyCode::Char('T') if !ctrl && !alt => {
                    self.trigger_preview_threat_alert();
                    return UiCommand::None;
                }
                KeyCode::Enter | KeyCode::Char(' ') => {
                    self.activate_selected_setting();
                    return UiCommand::None;
                }
                KeyCode::Left | KeyCode::Char('h') if !ctrl && !alt => {
                    self.step_selected_setting(-1);
                    return UiCommand::None;
                }
                KeyCode::Right | KeyCode::Char('l') if !ctrl && !alt => {
                    self.step_selected_setting(1);
                    return UiCommand::None;
                }
                KeyCode::Char('/') => {
                    return UiCommand::None;
                }
                _ => {}
            }
        }

        // 6. Primary workspace keybinds.
        match key.code {
            KeyCode::Char('q') => return UiCommand::Quit,
            KeyCode::Char('?') => {
                self.show_help_modal = !self.show_help_modal;
            }
            KeyCode::Char('/') => {
                self.search_active = true;
            }
            KeyCode::Char('!') => {
                if self.active_threat_alert.is_some() {
                    self.inspect_or_dismiss_threat_alert(snapshot);
                }
            }
            KeyCode::Esc => {
                if !self.search_query.is_empty() {
                    self.search_query.clear();
                    self.reset_active_selection();
                    self.set_toast("Cleared search filter");
                } else {
                    self.acknowledge_threat_alert();
                }
            }
            KeyCode::Char('1') => self.switch_tab(ActiveTab::Dashboard),
            KeyCode::Char('2') => self.switch_tab(ActiveTab::ThreatQueue),
            KeyCode::Char('3') => self.switch_tab(ActiveTab::Origins),
            KeyCode::Char('4') => self.switch_tab(ActiveTab::Destinations),
            KeyCode::Char('5') => self.switch_tab(ActiveTab::Errors),
            KeyCode::Char('6') => self.switch_tab(ActiveTab::LiveStream),
            KeyCode::Char('7') => self.switch_tab(ActiveTab::AiChat),
            KeyCode::Char('8') => self.switch_tab(ActiveTab::Settings),
            KeyCode::Tab => self.switch_tab(self.active_tab.next()),
            KeyCode::BackTab => self.switch_tab(self.active_tab.prev()),
            KeyCode::Char('S') => self.cycle_scroll_speed(),
            KeyCode::Char('J') => {
                let step = self.scroll_speed.boosted_step();
                self.move_selection(snapshot, step);
            }
            KeyCode::Char('K') => {
                let step = self.scroll_speed.boosted_step();
                self.move_selection(snapshot, -step);
            }
            KeyCode::Char('j') | KeyCode::Down => {
                let step = self.effective_scroll_step(key.modifiers);
                self.move_selection(snapshot, step);
            }
            KeyCode::Char('k') | KeyCode::Up => {
                let step = self.effective_scroll_step(key.modifiers);
                self.move_selection(snapshot, -step);
            }
            KeyCode::PageDown => {
                let step = self.active_page_step();
                self.move_selection(snapshot, step);
            }
            KeyCode::PageUp => {
                let step = self.active_page_step();
                self.move_selection(snapshot, -step);
            }
            KeyCode::Char('g') | KeyCode::Home => self.jump_top(snapshot),
            KeyCode::Char('G') | KeyCode::End => self.jump_bottom(snapshot),
            KeyCode::Enter => {
                if self.resolve_detail_target(snapshot).is_some() {
                    self.show_detail_modal = true;
                    self.detail_scroll = 0;
                }
            }
            KeyCode::Char('m')
                if matches!(
                    self.active_tab,
                    ActiveTab::ThreatQueue
                        | ActiveTab::Origins
                        | ActiveTab::Destinations
                        | ActiveTab::Errors
                        | ActiveTab::LiveStream
                ) =>
            {
                self.attach_selected_item_to_chat(snapshot);
            }
            KeyCode::Char('t') => {
                self.queue_filter = self.queue_filter.next();
                self.queue_table.select(Some(0));
                self.unlock_queue();
                if self.active_tab != ActiveTab::ThreatQueue {
                    self.switch_tab(ActiveTab::ThreatQueue);
                }
                self.set_toast(format!("Queue filter: {}", self.queue_filter.label()));
            }
            KeyCode::Char('s') => match self.active_tab {
                ActiveTab::ThreatQueue => {
                    self.queue_sort = self.queue_sort.next();
                    self.queue_table.select(Some(0));
                    self.unlock_queue();
                    self.set_toast(format!("Queue sort: {}", self.queue_sort.label()));
                }
                ActiveTab::Origins => {
                    self.origins_sort = self.origins_sort.next();
                    self.origins_table.select(Some(0));
                    self.frozen_origins = None;
                    self.set_toast(format!("Origins sort: {}", self.origins_sort.label()));
                }
                ActiveTab::Destinations => {
                    self.destinations_sort = self.destinations_sort.next();
                    self.destinations_table.select(Some(0));
                    self.frozen_destinations = None;
                    self.set_toast(format!("Destinations sort: {}", self.destinations_sort.label()));
                }
                _ => {}
            },
            KeyCode::Char(' ') => {
                if self.active_tab == ActiveTab::LiveStream {
                    if self.stream_is_frozen() {
                        self.stream_manual_paused = false;
                        self.stream_scroll_locked = false;
                        self.frozen_stream = None;
                        self.sync_stream_paused_flag();
                        let len = self.active_list_len(snapshot);
                        self.stream_table.select(if len > 0 { Some(0) } else { None });
                        self.set_toast("Live Stream resumed");
                    } else {
                        self.stream_manual_paused = true;
                        self.frozen_stream = Some(snapshot.live_stream.clone());
                        self.sync_stream_paused_flag();
                        self.set_toast("Live Stream paused");
                    }
                }
            }
            KeyCode::Char('v') if self.active_tab == ActiveTab::ThreatQueue => {
                return self.dispatch_queue_action(snapshot, QueueActionKind::Verify);
            }
            KeyCode::Char('v')
                if matches!(self.active_tab, ActiveTab::Origins | ActiveTab::Destinations) =>
            {
                return self.dispatch_endpoint_action(snapshot, EndpointActionKind::ToggleVerify);
            }
            KeyCode::Char('f') if self.active_tab == ActiveTab::Dashboard => {
                self.dashboard_feed_filter = self.dashboard_feed_filter.next();
                self.dashboard_feed_scroll = 0;
                self.frozen_dashboard_feed = None;
                self.set_toast(format!(
                    "Home feed filter: {}",
                    self.dashboard_feed_filter.label()
                ));
            }
            KeyCode::Char('f') if self.active_tab == ActiveTab::ThreatQueue => {
                return self.dispatch_queue_action(snapshot, QueueActionKind::Flag);
            }
            KeyCode::Char('f')
                if matches!(self.active_tab, ActiveTab::Origins | ActiveTab::Destinations) =>
            {
                return self.dispatch_endpoint_action(snapshot, EndpointActionKind::ToggleFlag);
            }
            KeyCode::Char('d') if self.active_tab == ActiveTab::ThreatQueue => {
                return self.dispatch_queue_action(snapshot, QueueActionKind::Dismiss);
            }
            KeyCode::Char('u') if self.active_tab == ActiveTab::ThreatQueue => {
                return self.dispatch_queue_action(snapshot, QueueActionKind::Revert);
            }
            KeyCode::Char('u')
                if matches!(self.active_tab, ActiveTab::Origins | ActiveTab::Destinations) =>
            {
                return self.dispatch_endpoint_action(snapshot, EndpointActionKind::Revert);
            }
            KeyCode::Char('a') if self.active_tab == ActiveTab::ThreatQueue => {
                return self.dispatch_queue_action(snapshot, QueueActionKind::Reassess);
            }
            KeyCode::Char('c')
                if matches!(self.active_tab, ActiveTab::ThreatQueue | ActiveTab::Dashboard) =>
            {
                if self.active_tab == ActiveTab::ThreatQueue {
                    self.clear_dismissed_in_frozen_queue();
                }
                self.set_toast("Cleared dismissed queue items");
                return UiCommand::Action(UserAction::ClearDismissed);
            }
            KeyCode::Char('p') if self.active_tab == ActiveTab::LiveStream => {
                return self.dispatch_promote_stream(snapshot);
            }
            KeyCode::Char('x')
                if matches!(
                    self.active_tab,
                    ActiveTab::ThreatQueue
                        | ActiveTab::Origins
                        | ActiveTab::Destinations
                        | ActiveTab::Errors
                        | ActiveTab::LiveStream
                ) =>
            {
                return self.dispatch_export_selected_item(snapshot);
            }
            KeyCode::Char('e') => {
                return self.dispatch_export_active_list();
            }
            KeyCode::Char('E') => {
                return self.dispatch_export_all_lists();
            }
            _ => {}
        }

        UiCommand::None
    }

    /// Handle mouse click (tab switching + row selection + AI Chat interaction) and scroll wheel navigation.
    pub fn handle_mouse(&mut self, mouse: MouseEvent, snapshot: &AppSnapshot) -> UiCommand {
        match mouse.kind {
            MouseEventKind::ScrollDown => {
                if self.show_detail_modal {
                    let step = (self.effective_scroll_step(mouse.modifiers) as u16).saturating_mul(2);
                    self.detail_scroll = self.detail_scroll.saturating_add(step);
                } else if !self.show_help_modal {
                    if self.active_tab == ActiveTab::AiChat {
                        let step = if is_fast_modifier(mouse.modifiers) {
                            (self.scroll_speed.boosted_step() as u16).saturating_mul(2)
                        } else {
                            (self.scroll_speed.step() as u16).saturating_mul(3)
                        };
                        self.scroll_chat_down(step);
                    } else {
                        let step = self.effective_scroll_step(mouse.modifiers);
                        self.move_selection(snapshot, step);
                    }
                }
            }
            MouseEventKind::ScrollUp => {
                if self.show_detail_modal {
                    let step = (self.effective_scroll_step(mouse.modifiers) as u16).saturating_mul(2);
                    self.detail_scroll = self.detail_scroll.saturating_sub(step);
                } else if !self.show_help_modal {
                    if self.active_tab == ActiveTab::AiChat {
                        let step = if is_fast_modifier(mouse.modifiers) {
                            (self.scroll_speed.boosted_step() as u16).saturating_mul(2)
                        } else {
                            (self.scroll_speed.step() as u16).saturating_mul(3)
                        };
                        self.scroll_chat_up(step);
                    } else {
                        let step = self.effective_scroll_step(mouse.modifiers);
                        self.move_selection(snapshot, -step);
                    }
                }
            }
            MouseEventKind::Down(MouseButton::Left) => {
                let col = mouse.column;
                let row = mouse.row;

                // Tab bar clicks switch tabs immediately.
                for &(rect, tab) in &self.tab_hitboxes {
                    if point_in_rect(col, row, rect) {
                        self.switch_tab(tab);
                        return UiCommand::None;
                    }
                }

                // Threat Alert Strip click inspects the active Threat (or dismisses preview).
                if !self.show_detail_modal && !self.show_help_modal && !self.search_active {
                    if let Some(alert_rect) = self.threat_alert_area {
                        if point_in_rect(col, row, alert_rect) {
                            self.inspect_or_dismiss_threat_alert(snapshot);
                            return UiCommand::None;
                        }
                    }
                }

                // AI Chat interactive hitboxes when no modal is open.
                if self.active_tab == ActiveTab::AiChat
                    && !self.show_detail_modal
                    && !self.show_help_modal
                    && !self.search_active
                {
                    if point_in_rect(col, row, self.chat_layout.input_area) {
                        self.chat_input_focused = true;
                        return UiCommand::None;
                    }
                    if let Some(detach_rect) = self.chat_layout.detach_context_area {
                        if point_in_rect(col, row, detach_rect) {
                            self.detach_chat_context();
                            return UiCommand::None;
                        }
                    }
                    if let Some(sidebar_detach) = self.chat_layout.sidebar_detach_area {
                        if point_in_rect(col, row, sidebar_detach) {
                            self.detach_chat_context();
                            return UiCommand::None;
                        }
                    }
                    let clicked_prompt = self
                        .chat_layout
                        .quick_prompt_hitboxes
                        .iter()
                        .find(|&&(rect, _)| point_in_rect(col, row, rect))
                        .map(|&(_, idx)| idx);
                    if let Some(prompt_idx) = clicked_prompt {
                        return self.submit_quick_prompt(prompt_idx);
                    }
                    return UiCommand::None;
                }

                // Portable Settings interactive hitboxes when no modal is open.
                if self.active_tab == ActiveTab::Settings
                    && !self.show_detail_modal
                    && !self.show_help_modal
                    && !self.search_active
                {
                    if let Some(rect) = self.settings_layout.btn_save_apply {
                        if point_in_rect(col, row, rect) {
                            self.cancel_settings_edit();
                            return self.dispatch_apply_settings();
                        }
                    }
                    if let Some(rect) = self.settings_layout.btn_auto_detect {
                        if point_in_rect(col, row, rect) {
                            self.cancel_settings_edit();
                            self.run_settings_discovery(true);
                            return UiCommand::None;
                        }
                    }
                    if let Some(rect) = self.settings_layout.btn_defaults {
                        if point_in_rect(col, row, rect) {
                            self.cancel_settings_edit();
                            self.reset_settings_to_defaults();
                            return UiCommand::None;
                        }
                    }
                    if let Some(rect) = self.settings_layout.btn_admin_relaunch {
                        if point_in_rect(col, row, rect) {
                            self.cancel_settings_edit();
                            return self.dispatch_relaunch_admin();
                        }
                    }
                    if let Some(rect) = self.settings_layout.btn_test_alert {
                        if point_in_rect(col, row, rect) {
                            self.cancel_settings_edit();
                            self.trigger_preview_threat_alert();
                            return UiCommand::None;
                        }
                    }
                    if let Some(rect) = self.settings_layout.edit_box_area {
                        if point_in_rect(col, row, rect) {
                            if !self.settings_editing {
                                self.begin_settings_edit_if_applicable();
                            }
                            return UiCommand::None;
                        }
                    }
                    let clicked_field = self
                        .settings_layout
                        .row_hitboxes
                        .iter()
                        .find(|&&(rect, _)| point_in_rect(col, row, rect))
                        .map(|&(_, idx)| idx);
                    if let Some(field_idx) = clicked_field {
                        if field_idx == self.settings_selected {
                            if !self.settings_editing {
                                self.activate_selected_setting();
                            }
                        } else {
                            self.cancel_settings_edit();
                            self.settings_selected = field_idx;
                        }
                        return UiCommand::None;
                    }
                    return UiCommand::None;
                }

                // Direct table row selection when no modal is open.
                if !self.show_detail_modal
                    && !self.show_help_modal
                    && !self.search_active
                    && point_in_rect(col, row, self.table_body_area)
                {
                    let relative_row = (row - self.table_body_area.y) as usize;
                    let len = self.active_list_len(snapshot);
                    if len > 0 {
                        let selected = if let Some(table_state) = self.active_table_state_mut() {
                            let target = (table_state.offset() + relative_row).min(len - 1);
                            table_state.select(Some(target));
                            Some(target)
                        } else {
                            None
                        };
                        if let Some(target) = selected {
                            self.sync_active_tab_scroll_lock(snapshot, target);
                        }
                    }
                }
            }
            _ => {}
        }
        UiCommand::None
    }

    /// Render the complete NetWatch interface for the current frame.
    pub fn render(&mut self, frame: &mut Frame, snapshot: &AppSnapshot) {
        self.sync_threat_alerts(snapshot);
        self.threat_alert_area = None;

        let full = frame.area();
        self.last_viewport_height = full.height;

        // Fill base canvas with deep midnight-blue background.
        frame.render_widget(
            Block::default().style(Style::default().bg(theme::BG_APP).fg(theme::TEXT_PRIMARY)),
            full,
        );

        if full.height < 6 || full.width < 20 {
            return;
        }

        let show_alert_strip = self.active_threat_alert.is_some() && full.height >= 8;
        let (header_area, alert_area, workspace_area, bottom_area) = if show_alert_strip {
            let layout = Layout::default()
                .direction(LayoutDirection::Vertical)
                .constraints([
                    Constraint::Length(3), // Persistent Top Header & Interactive Tab Bar
                    Constraint::Length(1), // Persistent Crimson Threat Alert Strip
                    Constraint::Min(2),    // Active Tab Workspace
                    Constraint::Length(1), // Bottom Context-Sensitive Keybind Bar
                ])
                .split(full);
            (layout[0], Some(layout[1]), layout[2], layout[3])
        } else {
            let layout = Layout::default()
                .direction(LayoutDirection::Vertical)
                .constraints([
                    Constraint::Length(3), // Persistent Top Header & Interactive Tab Bar
                    Constraint::Min(2),    // Active Tab Workspace
                    Constraint::Length(1), // Bottom Context-Sensitive Keybind Bar
                ])
                .split(full);
            (layout[0], None, layout[1], layout[2])
        };

        self.render_header(frame, header_area, snapshot);
        if let Some(rect) = alert_area {
            self.render_threat_alert_strip(frame, rect);
            self.threat_alert_area = Some(rect);
        }

        let mut bottom_lock_pill: Option<String> = None;
        self.table_body_area = match self.active_tab {
            ActiveTab::Dashboard => {
                let new_feed_items = if let Some(frozen) = self.frozen_dashboard_feed.as_deref() {
                    let live = dashboard::build_dashboard_feed(snapshot);
                    let delta = dashboard::count_new_feed_items(&live, frozen);
                    bottom_lock_pill = Some(if delta > 0 {
                        format!(" LOCKED (+{} new) [g/↑: Live] ", delta)
                    } else {
                        " LOCKED [g/↑: Live] ".to_string()
                    });
                    delta
                } else {
                    0
                };
                self.dashboard_feed_height = dashboard::render_dashboard(
                    frame,
                    workspace_area,
                    snapshot,
                    self.dashboard_feed_scroll,
                    self.dashboard_feed_filter,
                    self.frozen_dashboard_feed.as_deref(),
                    new_feed_items,
                );
                Rect::default()
            }
            ActiveTab::ThreatQueue => {
                if snapshot.queue.is_empty() {
                    self.unlock_queue();
                }
                let (queue, lock) = if let Some(frozen) = self.frozen_queue.as_deref() {
                    let new_items = count_new_queue_items(
                        &snapshot.queue,
                        frozen,
                        &self.frozen_queue_verified_ids,
                    );
                    bottom_lock_pill = Some(format_table_lock_pill(new_items));
                    (
                        frozen,
                        views::ScrollLockIndicator {
                            locked: true,
                            new_items,
                        },
                    )
                } else {
                    (snapshot.queue.as_slice(), views::ScrollLockIndicator::default())
                };
                views::render_threat_queue(
                    frame,
                    workspace_area,
                    queue,
                    self.queue_filter,
                    self.queue_sort,
                    &self.search_query,
                    lock,
                    &mut self.queue_table,
                )
            }
            ActiveTab::Origins => {
                if snapshot.origins.is_empty() {
                    self.frozen_origins = None;
                }
                let (endpoints, lock) = if let Some(frozen) = self.frozen_origins.as_deref() {
                    let new_items = count_new_endpoints(&snapshot.origins, frozen);
                    bottom_lock_pill = Some(format_table_lock_pill(new_items));
                    (
                        frozen,
                        views::ScrollLockIndicator {
                            locked: true,
                            new_items,
                        },
                    )
                } else {
                    (
                        snapshot.origins.as_slice(),
                        views::ScrollLockIndicator::default(),
                    )
                };
                views::render_endpoints_view(
                    frame,
                    workspace_area,
                    "Origins Catalog",
                    endpoints,
                    self.origins_sort,
                    &self.search_query,
                    lock,
                    &mut self.origins_table,
                )
            }
            ActiveTab::Destinations => {
                if snapshot.destinations.is_empty() {
                    self.frozen_destinations = None;
                }
                let (endpoints, lock) = if let Some(frozen) = self.frozen_destinations.as_deref() {
                    let new_items = count_new_endpoints(&snapshot.destinations, frozen);
                    bottom_lock_pill = Some(format_table_lock_pill(new_items));
                    (
                        frozen,
                        views::ScrollLockIndicator {
                            locked: true,
                            new_items,
                        },
                    )
                } else {
                    (
                        snapshot.destinations.as_slice(),
                        views::ScrollLockIndicator::default(),
                    )
                };
                views::render_endpoints_view(
                    frame,
                    workspace_area,
                    "Destinations Catalog",
                    endpoints,
                    self.destinations_sort,
                    &self.search_query,
                    lock,
                    &mut self.destinations_table,
                )
            }
            ActiveTab::Errors => {
                if snapshot.errors.is_empty() {
                    self.frozen_errors = None;
                }
                let (errors, lock) = if let Some(frozen) = self.frozen_errors.as_deref() {
                    let new_items = count_new_errors(&snapshot.errors, frozen);
                    bottom_lock_pill = Some(format_table_lock_pill(new_items));
                    (
                        frozen,
                        views::ScrollLockIndicator {
                            locked: true,
                            new_items,
                        },
                    )
                } else {
                    (
                        snapshot.errors.as_slice(),
                        views::ScrollLockIndicator::default(),
                    )
                };
                views::render_errors_view(
                    frame,
                    workspace_area,
                    snapshot,
                    errors,
                    &self.search_query,
                    lock,
                    &mut self.errors_table,
                )
            }
            ActiveTab::LiveStream => {
                let freeze_mode = self.stream_freeze_mode(snapshot);
                bottom_lock_pill = match freeze_mode {
                    views::StreamFreezeMode::Live => None,
                    views::StreamFreezeMode::ScrollLocked { new_events } => {
                        Some(format_table_lock_pill(new_events))
                    }
                    views::StreamFreezeMode::ManualPaused { new_events } => Some(if new_events > 0 {
                        format!(" PAUSED (+{} new) [Space: Live] ", new_events)
                    } else {
                        " PAUSED [Space: Live] ".to_string()
                    }),
                };
                let events: &[TrafficEvent] = self
                    .frozen_stream
                    .as_deref()
                    .unwrap_or(&snapshot.live_stream);
                views::render_live_stream(
                    frame,
                    workspace_area,
                    events,
                    freeze_mode,
                    &self.search_query,
                    &mut self.stream_table,
                )
            }
            ActiveTab::AiChat => {
                let chat_state = chat::ChatRenderState {
                    messages: &self.chat_messages,
                    input: &self.chat_input,
                    cursor: self.chat_cursor,
                    input_focused: self.chat_input_focused,
                    in_flight: self.chat_in_flight,
                    focused_context: self.chat_focused_context.as_deref(),
                    scroll_from_bottom: self.chat_scroll_from_bottom,
                    pinned_scroll_top: self.chat_pinned_scroll_top,
                    has_new_below: self.chat_new_below,
                    anim_frame: self.anim_frame,
                };
                let areas = chat::render_chat_view(frame, workspace_area, snapshot, &chat_state);
                self.chat_max_scroll = areas.max_scroll;
                self.chat_scroll_from_bottom = areas.effective_scroll_from_bottom;
                self.chat_pinned_scroll_top = None;
                if self.chat_scroll_from_bottom == 0 {
                    self.chat_new_below = false;
                }
                self.chat_layout = areas;
                Rect::default()
            }
            ActiveTab::Settings => {
                let settings_state = settings::SettingsRenderState {
                    draft: &self.settings_draft,
                    saved: &self.settings_saved,
                    settings_path: &self.settings_path,
                    base_dir: &self.settings_base_dir,
                    is_admin: self.settings_is_admin,
                    mcp_status: &snapshot.mcp_status,
                    discovery: &self.settings_discovery,
                    discovery_done: self.settings_discovery_done,
                    selected_idx: self.settings_selected,
                    scroll_offset: self.settings_scroll,
                    editing: self.settings_editing,
                    edit_buf: &self.settings_edit_buf,
                    edit_cursor: self.settings_edit_cursor,
                };
                let areas = settings::render_settings_view(frame, workspace_area, &settings_state);
                self.settings_scroll = areas.effective_scroll_offset;
                self.settings_layout = areas;
                Rect::default()
            }
        };

        self.render_bottom_bar(frame, bottom_area, bottom_lock_pill);

        // Overlays & Modals (ordered bottom-to-top)
        if self.show_detail_modal {
            if let Some(target) = self.resolve_detail_target(snapshot) {
                modals::render_detail_modal(frame, full, &target, self.detail_scroll);
            }
        }
        if self.show_help_modal {
            modals::render_help_modal(frame, full);
        }
        if self.search_active {
            modals::render_search_overlay(frame, full, &self.search_query);
        }
        if let Some(toast) = &self.toast {
            modals::render_toast_banner(frame, full, &toast.message);
        }
    }

    // -----------------------------------------------------------------------
    // Header & Bottom Bar Chrome
    // -----------------------------------------------------------------------

    fn render_header(&mut self, frame: &mut Frame, area: Rect, snapshot: &AppSnapshot) {
        let lines = Layout::default()
            .direction(LayoutDirection::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(1),
            ])
            .split(area);

        self.render_header_status_line(frame, lines[0], snapshot);
        let active_span = self.render_header_tabs_line(frame, lines[1], snapshot);
        self.render_header_divider(frame, lines[2], active_span);
    }

    fn render_threat_alert_strip(&self, frame: &mut Frame, area: Rect) {
        let Some(alert) = &self.active_threat_alert else {
            return;
        };

        let tag = if alert.is_preview {
            " ! THREAT ALERT (PREVIEW) ! "
        } else {
            " ! THREAT ALERT ! "
        };
        let (tag_fg, tag_bg) = if self.anim_frame % 2 == 0 {
            (theme::BG_APP, theme::AMBER)
        } else {
            (theme::TEXT_BRIGHT, theme::CRIMSON)
        };

        let right_hint = if alert.is_preview {
            " [!] Dismiss  [Esc] Ack "
        } else if area.width >= 112 {
            " [!] Inspect  [2] Queue  [Esc] Ack "
        } else {
            " [!] Inspect  [Esc] Ack "
        };
        let right_w = (right_hint.chars().count() as u16).min(area.width.saturating_sub(20));

        let cols = Layout::default()
            .direction(LayoutDirection::Horizontal)
            .constraints([Constraint::Min(20), Constraint::Length(right_w)])
            .split(area);

        let id_prefix = alert
            .queue_id
            .map(|id| format!("#{} ", id))
            .unwrap_or_default();
        let extra = if !alert.is_preview && alert.total_threats > 1 {
            format!(" (+{} more)", alert.total_threats - 1)
        } else {
            String::new()
        };
        let body = format!(
            "{}{} ({}) • Risk {} • {}{}",
            id_prefix, alert.remote, alert.process, alert.risk_score, alert.category, extra
        );
        let body_budget = (cols[0].width as usize)
            .saturating_sub(tag.chars().count() + 2)
            .max(8);

        let left_line = Line::from(vec![
            Span::styled(
                tag,
                Style::default()
                    .fg(tag_fg)
                    .bg(tag_bg)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("  ", Style::default().bg(theme::BG_TITLE_ALERT)),
            Span::styled(
                theme::truncate(&body, body_budget),
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .bg(theme::BG_TITLE_ALERT)
                    .add_modifier(Modifier::BOLD),
            ),
        ]);

        frame.render_widget(
            Paragraph::new(left_line).style(Style::default().bg(theme::BG_TITLE_ALERT)),
            cols[0],
        );
        frame.render_widget(
            Paragraph::new(Span::styled(
                right_hint,
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .bg(theme::BG_TITLE_ALERT)
                    .add_modifier(Modifier::BOLD),
            ))
            .alignment(Alignment::Right)
            .style(Style::default().bg(theme::BG_TITLE_ALERT)),
            cols[1],
        );
    }

    fn render_header_status_line(&self, frame: &mut Frame, area: Rect, snapshot: &AppSnapshot) {
        let wide = area.width >= 122;

        // Live throughput (prefer latest rolling history; fall back to interface sum).
        let rx_kbps = snapshot
            .rx_history_kbps
            .last()
            .copied()
            .filter(|&v| v > 0)
            .unwrap_or_else(|| {
                snapshot
                    .interfaces
                    .iter()
                    .map(|i| i.rx_bytes_per_sec / 1024)
                    .sum()
            });
        let tx_kbps = snapshot
            .tx_history_kbps
            .last()
            .copied()
            .filter(|&v| v > 0)
            .unwrap_or_else(|| {
                snapshot
                    .interfaces
                    .iter()
                    .map(|i| i.tx_bytes_per_sec / 1024)
                    .sum()
            });

        // Queue & Threat alert pill counts & colors.
        let threats = snapshot.verdict_counts.threat;
        let suspicious = snapshot.verdict_counts.suspicious;
        let unverified = snapshot.verdict_counts.unverified + snapshot.verdict_counts.pending_ai;
        let active_queue = active_queue_count(snapshot);

        let (q_fg, q_bg) = if threats > 0 {
            (theme::CRIMSON, theme::CRIMSON_BG)
        } else if suspicious > 0 || unverified > 0 || active_queue > 0 {
            (theme::AMBER, theme::AMBER_BG)
        } else {
            (theme::EMERALD, theme::EMERALD_BG)
        };

        let threat_pill_text = if threats > 0 {
            Some(format!(" ! THREAT: {} ", threats))
        } else {
            None
        };
        let queue_pill_text = format!(" QUEUE: {} ", active_queue);
        let rate_spans = if wide {
            vec![
                Span::styled("▼", Style::default().fg(theme::CYAN)),
                Span::styled(
                    format!("{} ", theme::format_rate_kbps(rx_kbps)),
                    Style::default().fg(theme::TEXT_PRIMARY),
                ),
                Span::styled("▲", Style::default().fg(theme::EMERALD)),
                Span::styled(
                    format!("{} ", theme::format_rate_kbps(tx_kbps)),
                    Style::default().fg(theme::TEXT_PRIMARY),
                ),
            ]
        } else {
            vec![
                Span::styled("▼", Style::default().fg(theme::CYAN)),
                Span::styled(
                    format!("{} ", theme::format_rate_compact(rx_kbps)),
                    Style::default().fg(theme::TEXT_PRIMARY),
                ),
                Span::styled("▲", Style::default().fg(theme::EMERALD)),
                Span::styled(
                    format!("{} ", theme::format_rate_compact(tx_kbps)),
                    Style::default().fg(theme::TEXT_PRIMARY),
                ),
            ]
        };

        let mcp_pill_text = if wide && snapshot.mcp_status.state == McpServerState::Listening {
            let port_str = snapshot
                .mcp_status
                .endpoint_url
                .rsplit_once(':')
                .and_then(|(_, rest)| rest.split('/').next())
                .unwrap_or("11436");
            Some(format!(" MCP:{} ", port_str))
        } else {
            None
        };
        let mcp_badge_len = mcp_pill_text
            .as_ref()
            .map(|m| m.chars().count() + 1)
            .unwrap_or(0);
        let full_badge_len = if self.is_fullscreen { 11 } else { 0 }; // "[F11 FULL] "
        let threat_badge_len = threat_pill_text
            .as_ref()
            .map(|t| t.chars().count() + 1)
            .unwrap_or(0);
        let right_text_len: usize = rate_spans
            .iter()
            .map(|s| s.content.chars().count())
            .sum::<usize>()
            + mcp_badge_len
            + full_badge_len
            + threat_badge_len
            + queue_pill_text.chars().count()
            + 1;
        let right_w = (right_text_len as u16).min(area.width.saturating_sub(20));

        let cols = Layout::default()
            .direction(LayoutDirection::Horizontal)
            .constraints([Constraint::Min(20), Constraint::Length(right_w)])
            .split(area);

        // AI Engine status pill (budget-aware so it stays crisp at 100..=140 cols)
        let brand_pill = " NETWATCH ";
        let mode_pill = theme::capture_mode_pill(snapshot.capture_mode);
        let prefix_len = brand_pill.chars().count() + 1 + mode_pill.content.chars().count() + 1;
        let ai_budget = (cols[0].width as usize).saturating_sub(prefix_len);

        let ai = &snapshot.ai_status;
        let (ai_fg, ai_bg) = theme::ai_state_style(ai.state);
        let model = theme::short_model_name(&ai.model_name);
        let ai_pill_text = match ai.state {
            AiEngineState::ReadyIdle => {
                let full = format!(
                    " {} • AI READY • {}ms • {} assessed ",
                    model, ai.avg_latency_ms, ai.total_assessments
                );
                let medium = format!(
                    " {} • AI READY • {}ms ({}) ",
                    model, ai.avg_latency_ms, ai.total_assessments
                );
                let short = format!(" {} • AI READY ", model);
                if wide && full.chars().count() <= ai_budget {
                    full
                } else if medium.chars().count() <= ai_budget {
                    medium
                } else if short.chars().count() <= ai_budget {
                    short
                } else {
                    " AI READY ".to_string()
                }
            }
            AiEngineState::Assessing => {
                let full = if ai.pending_requests > 0 {
                    format!(" {} • ASSESSING... ({}) ", model, ai.pending_requests)
                } else {
                    format!(" {} • ASSESSING... ", model)
                };
                if full.chars().count() <= ai_budget {
                    full
                } else {
                    " ASSESSING... ".to_string()
                }
            }
            AiEngineState::Downloading => {
                let dots = match self.anim_frame % 3 {
                    0 => ".",
                    1 => "..",
                    _ => "...",
                };
                let detail_clean = ai
                    .status_detail
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|d| {
                        d.strip_prefix("Downloading ")
                            .or_else(|| d.strip_prefix("downloading "))
                            .or_else(|| d.strip_prefix("DOWNLOADING "))
                            .unwrap_or(d)
                    });
                if let Some(clean) = detail_clean {
                    let full = format!(" {} • DOWNLOADING {} ", model, theme::truncate(clean, 24));
                    let pct_token = clean
                        .split_whitespace()
                        .find(|tok| tok.ends_with('%'))
                        .unwrap_or(clean);
                    let medium = format!(" {} • DOWNLOADING {} ", model, theme::truncate(pct_token, 10));
                    let compact = format!(" DOWNLOADING {} ", theme::truncate(pct_token, 10));
                    if full.chars().count() <= ai_budget {
                        full
                    } else if medium.chars().count() <= ai_budget {
                        medium
                    } else {
                        compact
                    }
                } else {
                    let full = format!(" {} • DOWNLOADING{} ", model, dots);
                    if full.chars().count() <= ai_budget {
                        full
                    } else {
                        format!(" DOWNLOADING{} ", dots)
                    }
                }
            }
            AiEngineState::Starting => {
                let full = format!(" {} • STARTING... ", model);
                if full.chars().count() <= ai_budget {
                    full
                } else {
                    " STARTING... ".to_string()
                }
            }
            AiEngineState::DegradedHeuristicsOnly => " HEURISTICS ONLY ".to_string(),
            AiEngineState::Disabled => " AI DISABLED ".to_string(),
        };

        let left_line = Line::from(vec![
            Span::styled(
                brand_pill,
                Style::default()
                    .fg(theme::BG_APP)
                    .bg(theme::CYAN)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
            mode_pill,
            Span::raw(" "),
            Span::styled(
                ai_pill_text,
                Style::default()
                    .fg(ai_fg)
                    .bg(ai_bg)
                    .add_modifier(Modifier::BOLD),
            ),
        ]);

        let mut right_spans = rate_spans;
        if let Some(mcp_txt) = mcp_pill_text {
            right_spans.push(Span::styled(
                mcp_txt,
                Style::default()
                    .fg(theme::MAGENTA)
                    .bg(theme::MAGENTA_BG)
                    .add_modifier(Modifier::BOLD),
            ));
            right_spans.push(Span::raw(" "));
        }
        if self.is_fullscreen {
            right_spans.push(Span::styled(
                "[F11 FULL]",
                Style::default()
                    .fg(theme::BG_APP)
                    .bg(theme::CYAN_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ));
            right_spans.push(Span::raw(" "));
        }
        if let Some(threat_txt) = threat_pill_text {
            let (t_fg, t_bg) = if self.anim_frame % 2 == 0 {
                (theme::TEXT_BRIGHT, theme::BG_TITLE_ALERT)
            } else {
                (theme::BG_APP, theme::CRIMSON)
            };
            right_spans.push(Span::styled(
                threat_txt,
                Style::default()
                    .fg(t_fg)
                    .bg(t_bg)
                    .add_modifier(Modifier::BOLD),
            ));
            right_spans.push(Span::raw(" "));
        }
        right_spans.push(Span::styled(
            queue_pill_text,
            Style::default()
                .fg(q_fg)
                .bg(q_bg)
                .add_modifier(Modifier::BOLD),
        ));
        right_spans.push(Span::raw(" "));

        frame.render_widget(
            Paragraph::new(left_line).style(Style::default().bg(theme::BG_HEADER)),
            cols[0],
        );
        frame.render_widget(
            Paragraph::new(Line::from(right_spans))
                .alignment(Alignment::Right)
                .style(Style::default().bg(theme::BG_HEADER)),
            cols[1],
        );
    }

    fn render_header_tabs_line(
        &mut self,
        frame: &mut Frame,
        area: Rect,
        snapshot: &AppSnapshot,
    ) -> Option<(u16, u16)> {
        let q_count = active_queue_count(snapshot);
        let o_count = snapshot.origins.len();
        let d_count = snapshot.destinations.len();
        let e_count = snapshot.errors.len();
        let has_chat_attach = self.chat_focused_context.is_some();
        let has_chat_dot = self.chat_in_flight || self.chat_unread;
        let chat_label = match (has_chat_attach, has_chat_dot) {
            (true, true) => "[7] AI Chat @●".to_string(),
            (true, false) => "[7] AI Chat @".to_string(),
            (false, true) => "[7] AI Chat ●".to_string(),
            (false, false) => "[7] AI Chat".to_string(),
        };
        let settings_dirty = self.settings_is_dirty();
        let settings_label = if settings_dirty {
            "[8] Settings*".to_string()
        } else {
            "[8] Settings".to_string()
        };
        let settings_short_label = if settings_dirty {
            "[8] Set*".to_string()
        } else {
            "[8] Set".to_string()
        };

        let q_s = theme::format_count(q_count as u64);
        let o_s = theme::format_count(o_count as u64);
        let d_s = theme::format_count(d_count as u64);
        let e_s = theme::format_count(e_count as u64);

        let full_labels: [(ActiveTab, String); 8] = [
            (ActiveTab::Dashboard, "[1] Dashboard".to_string()),
            (ActiveTab::ThreatQueue, format!("[2] Threat Queue ({})", q_s)),
            (ActiveTab::Origins, format!("[3] Origins ({})", o_s)),
            (ActiveTab::Destinations, format!("[4] Destinations ({})", d_s)),
            (ActiveTab::Errors, format!("[5] Errors ({})", e_s)),
            (ActiveTab::LiveStream, "[6] Live Stream".to_string()),
            (ActiveTab::AiChat, chat_label.clone()),
            (ActiveTab::Settings, settings_label.clone()),
        ];

        let medium_labels: [(ActiveTab, String); 8] = [
            (ActiveTab::Dashboard, "[1] Dashboard".to_string()),
            (ActiveTab::ThreatQueue, format!("[2] Queue ({})", q_s)),
            (ActiveTab::Origins, format!("[3] Origins ({})", o_s)),
            (ActiveTab::Destinations, format!("[4] Dests ({})", d_s)),
            (ActiveTab::Errors, format!("[5] Errors ({})", e_s)),
            (ActiveTab::LiveStream, "[6] Stream".to_string()),
            (ActiveTab::AiChat, chat_label.clone()),
            (ActiveTab::Settings, settings_label.clone()),
        ];

        let compact_labels: [(ActiveTab, String); 8] = [
            (ActiveTab::Dashboard, "[1] Dash".to_string()),
            (ActiveTab::ThreatQueue, format!("[2] Queue({})", q_s)),
            (ActiveTab::Origins, format!("[3] Orig({})", o_s)),
            (ActiveTab::Destinations, format!("[4] Dest({})", d_s)),
            (ActiveTab::Errors, format!("[5] Err({})", e_s)),
            (ActiveTab::LiveStream, "[6] Stream".to_string()),
            (ActiveTab::AiChat, chat_label.clone()),
            (ActiveTab::Settings, settings_label.clone()),
        ];

        let tight_labels: [(ActiveTab, String); 8] = [
            (ActiveTab::Dashboard, "[1] Dash".to_string()),
            (ActiveTab::ThreatQueue, format!("[2] Q({})", q_s)),
            (ActiveTab::Origins, format!("[3] O({})", o_s)),
            (ActiveTab::Destinations, format!("[4] D({})", d_s)),
            (ActiveTab::Errors, format!("[5] E({})", e_s)),
            (ActiveTab::LiveStream, "[6] Strm".to_string()),
            (ActiveTab::AiChat, chat_label.clone()),
            (ActiveTab::Settings, settings_label),
        ];

        let ultra_compact_labels: [(ActiveTab, String); 8] = [
            (ActiveTab::Dashboard, "[1]Dash".to_string()),
            (ActiveTab::ThreatQueue, format!("[2]Q({})", q_s)),
            (ActiveTab::Origins, format!("[3]O({})", o_s)),
            (ActiveTab::Destinations, format!("[4]D({})", d_s)),
            (ActiveTab::Errors, format!("[5]E({})", e_s)),
            (ActiveTab::LiveStream, "[6]Strm".to_string()),
            (ActiveTab::AiChat, chat_label),
            (ActiveTab::Settings, settings_short_label),
        ];

        // Reserve chars for ` @●` (AI Chat) and `*` (Settings dirty) so tabs never jump.
        let dot_reserve = if has_chat_dot { 0 } else { 2 };
        let attach_reserve = if has_chat_attach { 0 } else { 1 };
        let dirty_reserve = if settings_dirty { 0 } else { 1 };

        #[derive(Clone, Copy)]
        enum TabPad {
            Both,
            Left,
            None,
        }

        let total_w = |items: &[(ActiveTab, String); 8], sep: &str, pad: TabPad| -> usize {
            let pad_each = match pad {
                TabPad::Both => 2,
                TabPad::Left => 1,
                TabPad::None => 0,
            };
            1 + items
                .iter()
                .map(|(_, l)| l.chars().count() + pad_each)
                .sum::<usize>()
                + 7 * sep.chars().count()
                + dot_reserve
                + attach_reserve
                + dirty_reserve
        };

        let avail = area.width as usize;
        let (labels, sep, pad) = if total_w(&full_labels, " │ ", TabPad::Both) <= avail {
            (full_labels, " │ ", TabPad::Both)
        } else if total_w(&full_labels, "│", TabPad::Both) <= avail {
            (full_labels, "│", TabPad::Both)
        } else if total_w(&full_labels, "│", TabPad::Left) <= avail {
            (full_labels, "│", TabPad::Left)
        } else if total_w(&medium_labels, "│", TabPad::Both) <= avail {
            (medium_labels, "│", TabPad::Both)
        } else if total_w(&medium_labels, "│", TabPad::Left) <= avail {
            (medium_labels, "│", TabPad::Left)
        } else if total_w(&compact_labels, "│", TabPad::Both) <= avail {
            (compact_labels, "│", TabPad::Both)
        } else if total_w(&compact_labels, "│", TabPad::Left) <= avail {
            (compact_labels, "│", TabPad::Left)
        } else if total_w(&tight_labels, "│", TabPad::Both) <= avail {
            (tight_labels, "│", TabPad::Both)
        } else if total_w(&tight_labels, "│", TabPad::Left) <= avail {
            (tight_labels, "│", TabPad::Left)
        } else if total_w(&tight_labels, "│", TabPad::None) <= avail {
            (tight_labels, "│", TabPad::None)
        } else {
            (ultra_compact_labels, "│", TabPad::None)
        };

        self.tab_hitboxes.clear();
        let mut spans: Vec<Span<'static>> = vec![Span::raw(" ")];
        let mut cursor_x = area.x.saturating_add(1);
        let mut active_range: Option<(u16, u16)> = None;

        for (idx, (tab, label)) in labels.into_iter().enumerate() {
            if idx > 0 {
                spans.push(Span::styled(sep, Style::default().fg(theme::BORDER_DIM)));
                cursor_x = cursor_x.saturating_add(sep.chars().count() as u16);
            }

            let is_active = tab == self.active_tab;
            let padded = match pad {
                TabPad::Both => format!(" {} ", label),
                TabPad::Left => format!(" {}", label),
                TabPad::None => label,
            };
            let w = padded.chars().count() as u16;

            let rect = Rect {
                x: cursor_x,
                y: area.y,
                width: w,
                height: 1,
            };
            self.tab_hitboxes.push((rect, tab));
            if is_active {
                active_range = Some((cursor_x, w));
            }

            let style = if is_active {
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .bg(theme::BG_SELECTED)
                    .add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
            } else if tab == ActiveTab::ThreatQueue && snapshot.verdict_counts.threat > 0 {
                Style::default()
                    .fg(theme::CRIMSON)
                    .add_modifier(Modifier::BOLD)
            } else if tab == ActiveTab::AiChat && self.chat_in_flight {
                Style::default()
                    .fg(theme::CYAN_BRIGHT)
                    .add_modifier(Modifier::BOLD)
            } else if tab == ActiveTab::AiChat && self.chat_unread {
                Style::default()
                    .fg(theme::EMERALD)
                    .add_modifier(Modifier::BOLD)
            } else if tab == ActiveTab::AiChat && has_chat_attach {
                Style::default()
                    .fg(theme::MAGENTA)
                    .add_modifier(Modifier::BOLD)
            } else if tab == ActiveTab::Settings && settings_dirty {
                Style::default()
                    .fg(theme::AMBER)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme::TEXT_SECONDARY)
            };

            spans.push(Span::styled(padded, style));
            cursor_x = cursor_x.saturating_add(w);
        }

        frame.render_widget(
            Paragraph::new(Line::from(spans)).style(Style::default().bg(theme::BG_HEADER)),
            area,
        );
        active_range
    }

    fn render_header_divider(
        &self,
        frame: &mut Frame,
        area: Rect,
        active_span: Option<(u16, u16)>,
    ) {
        let total = area.width as usize;
        let line = if let Some((start_x, width)) = active_span {
            let rel_start = start_x.saturating_sub(area.x) as usize;
            let rel_start = rel_start.min(total);
            let active_w = (width as usize).min(total.saturating_sub(rel_start));
            let after_w = total.saturating_sub(rel_start + active_w);

            Line::from(vec![
                Span::styled("─".repeat(rel_start), Style::default().fg(theme::BORDER_DIM)),
                Span::styled("━".repeat(active_w), Style::default().fg(theme::CYAN)),
                Span::styled("─".repeat(after_w), Style::default().fg(theme::BORDER_DIM)),
            ])
        } else {
            Line::from(Span::styled(
                "─".repeat(total),
                Style::default().fg(theme::BORDER_DIM),
            ))
        };

        frame.render_widget(
            Paragraph::new(line).style(Style::default().bg(theme::BG_APP)),
            area,
        );
    }

    fn render_bottom_bar(&self, frame: &mut Frame, area: Rect, lock_pill: Option<String>) {
        let right_pill = if self.active_tab == ActiveTab::AiChat {
            if self.chat_input_focused {
                Some((" CHAT: INSERT ".to_string(), theme::BG_APP, theme::CYAN))
            } else {
                Some((" CHAT: NAV ".to_string(), theme::TEXT_PRIMARY, theme::BG_CHIP))
            }
        } else if self.active_tab == ActiveTab::Settings {
            if self.settings_editing {
                Some((" SETTINGS: EDIT ".to_string(), theme::BG_APP, theme::AMBER))
            } else if self.settings_is_dirty() {
                Some((" UNSAVED ".to_string(), theme::AMBER, theme::AMBER_BG))
            } else {
                Some((" SAVED ".to_string(), theme::EMERALD, theme::EMERALD_BG))
            }
        } else if let Some(pill) = lock_pill {
            if self.active_tab == ActiveTab::Dashboard || area.width >= 122 {
                Some((pill, theme::AMBER, theme::AMBER_BG))
            } else if !self.search_query.is_empty() {
                Some((
                    format!(
                        " FILTER: \"{}\" [Esc] ",
                        theme::truncate(&self.search_query, 18)
                    ),
                    theme::AMBER,
                    theme::AMBER_BG,
                ))
            } else {
                None
            }
        } else if !self.search_query.is_empty() {
            Some((
                format!(
                    " FILTER: \"{}\" [Esc] ",
                    theme::truncate(&self.search_query, 18)
                ),
                theme::AMBER,
                theme::AMBER_BG,
            ))
        } else {
            None
        };

        let speed_pill = if self.scroll_speed != ScrollSpeed::Normal {
            Some((
                format!(" SCROLL: {} [S] ", self.scroll_speed.label()),
                theme::BG_APP,
                theme::CYAN_BRIGHT,
            ))
        } else {
            None
        };

        let mut right_spans: Vec<Span<'static>> = Vec::new();
        if let Some((pill, fg, bg)) = speed_pill {
            right_spans.push(Span::styled(
                pill,
                Style::default()
                    .fg(fg)
                    .bg(bg)
                    .add_modifier(Modifier::BOLD),
            ));
        }
        if let Some((pill, fg, bg)) = right_pill {
            if !right_spans.is_empty() {
                right_spans.push(Span::raw(" "));
            }
            right_spans.push(Span::styled(
                pill,
                Style::default()
                    .fg(fg)
                    .bg(bg)
                    .add_modifier(Modifier::BOLD),
            ));
        }

        let right_w = if right_spans.is_empty() {
            0
        } else {
            let content_w: usize = right_spans
                .iter()
                .map(|s| s.content.chars().count())
                .sum();
            ((content_w + 1) as u16).min(area.width.saturating_sub(10))
        };
        let w = area.width.saturating_sub(right_w);

        let mut left_spans: Vec<Span<'static>> = vec![Span::raw(" ")];

        match self.active_tab {
            ActiveTab::Dashboard => {
                left_spans.extend(theme::key_hint("1-8", "Tabs"));
                if w >= 122 {
                    left_spans.extend(theme::key_hint("2", "Threat Queue"));
                    left_spans.extend(theme::key_hint("7", "AI Chat"));
                    left_spans.extend(theme::key_hint("Enter", "Top Threat"));
                    left_spans.extend(theme::key_hint("e", "ExpList"));
                    left_spans.extend(theme::key_hint("E", "ExpAll"));
                    left_spans.extend(theme::key_hint("F11", "Full"));
                    left_spans.extend(theme::key_hint("?", "Help"));
                    left_spans.extend(theme::key_hint("q", "Quit"));
                } else if w >= 92 {
                    left_spans.extend(theme::key_hint("7", "AI Chat"));
                    left_spans.extend(theme::key_hint("Enter", "Top"));
                    left_spans.extend(theme::key_hint("e", "ExpList"));
                    left_spans.extend(theme::key_hint("E", "ExpAll"));
                    left_spans.extend(theme::key_hint("F11", "Full"));
                    left_spans.extend(theme::key_hint("?", "Help"));
                    left_spans.extend(theme::key_hint("q", "Quit"));
                } else {
                    left_spans.extend(theme::key_hint("7", "Chat"));
                    left_spans.extend(theme::key_hint("e", "Exp"));
                    left_spans.extend(theme::key_hint("E", "All"));
                    left_spans.extend(theme::key_hint("F11", "Full"));
                    left_spans.extend(theme::key_hint("?", "Help"));
                }
            }
            ActiveTab::ThreatQueue => {
                if w >= 136 {
                    left_spans.extend(theme::key_hint("j/k", "Nav"));
                    left_spans.extend(theme::key_hint("v", "Verify"));
                    left_spans.extend(theme::key_hint("f", "Flag"));
                    left_spans.extend(theme::key_hint("d", "Dism"));
                    left_spans.extend(theme::key_hint("u", "Rev"));
                    left_spans.extend(theme::key_hint("a", "AI"));
                    left_spans.extend(theme::key_hint("t", "Filter"));
                    left_spans.extend(theme::key_hint("s", "Sort"));
                    left_spans.extend(theme::key_hint("e", "ExpList"));
                    left_spans.extend(theme::key_hint("E", "ExpAll"));
                    left_spans.extend(theme::key_hint("x", "ExpItem"));
                    left_spans.extend(theme::key_hint("F11", "Full"));
                    left_spans.extend(theme::key_hint("?", "Help"));
                } else {
                    left_spans.extend(theme::key_hint("v/f/d/u", "Mark/Rev"));
                    left_spans.extend(theme::key_hint("t/s", "Flt/Srt"));
                    if w >= 96 {
                        left_spans.extend(theme::key_hint("m", "AI"));
                    }
                    left_spans.extend(theme::key_hint("e", "ExpList"));
                    left_spans.extend(theme::key_hint("E", "ExpAll"));
                    left_spans.extend(theme::key_hint("x", "ExpItem"));
                    left_spans.extend(theme::key_hint("F11", "Full"));
                    if w >= 102 {
                        left_spans.extend(theme::key_hint("?", "Help"));
                    }
                }
            }
            ActiveTab::Origins | ActiveTab::Destinations => {
                if w >= 124 {
                    left_spans.extend(theme::key_hint("j/k", "Nav"));
                    left_spans.extend(theme::key_hint("v/f/u", "Mark/Rev"));
                    left_spans.extend(theme::key_hint("Enter", "Info"));
                    left_spans.extend(theme::key_hint("m", "Ask AI"));
                    left_spans.extend(theme::key_hint("s", "Sort"));
                    left_spans.extend(theme::key_hint("/", "Find"));
                } else {
                    left_spans.extend(theme::key_hint("v/f/u", "Mark"));
                    left_spans.extend(theme::key_hint("s", "Sort"));
                    left_spans.extend(theme::key_hint("/", "Find"));
                }
                left_spans.extend(theme::key_hint("e", "ExpList"));
                left_spans.extend(theme::key_hint("E", "ExpAll"));
                left_spans.extend(theme::key_hint("x", "ExpItem"));
                left_spans.extend(theme::key_hint("F11", "Full"));
                left_spans.extend(theme::key_hint("?", "Help"));
            }
            ActiveTab::Errors => {
                if w >= 120 {
                    left_spans.extend(theme::key_hint("j/k", "Nav"));
                    left_spans.extend(theme::key_hint("Enter", "Inspect"));
                    left_spans.extend(theme::key_hint("m", "Ask AI"));
                    left_spans.extend(theme::key_hint("/", "Search"));
                } else {
                    left_spans.extend(theme::key_hint("Enter", "Info"));
                    left_spans.extend(theme::key_hint("m", "AI"));
                    left_spans.extend(theme::key_hint("/", "Find"));
                }
                left_spans.extend(theme::key_hint("e", "ExpList"));
                left_spans.extend(theme::key_hint("E", "ExpAll"));
                left_spans.extend(theme::key_hint("x", "ExpItem"));
                left_spans.extend(theme::key_hint("F11", "Full"));
                left_spans.extend(theme::key_hint("?", "Help"));
            }
            ActiveTab::LiveStream => {
                let space_lbl = if self.stream_manual_paused {
                    "Resume"
                } else if self.stream_scroll_locked {
                    "Live"
                } else {
                    "Pause"
                };
                left_spans.extend(theme::key_hint("Space", space_lbl));
                if w >= 128 {
                    left_spans.extend(theme::key_hint("p", "Promote"));
                    left_spans.extend(theme::key_hint("m", "Ask AI"));
                    left_spans.extend(theme::key_hint("Enter", "Info"));
                    left_spans.extend(theme::key_hint("/", "Search"));
                } else {
                    left_spans.extend(theme::key_hint("p", "Queue"));
                }
                left_spans.extend(theme::key_hint("e", "ExpList"));
                left_spans.extend(theme::key_hint("E", "ExpAll"));
                left_spans.extend(theme::key_hint("x", "ExpItem"));
                left_spans.extend(theme::key_hint("F11", "Full"));
                left_spans.extend(theme::key_hint("?", "Help"));
            }
            ActiveTab::AiChat => {
                if self.chat_input_focused {
                    left_spans.extend(theme::key_hint("Enter", "Send"));
                    left_spans.extend(theme::key_hint("F1-F4", if w >= 120 { "Quick Ask" } else { "Quick" }));
                    if w >= 120 {
                        left_spans.extend(theme::key_hint("↑/↓", "Scroll"));
                    }
                    left_spans.extend(theme::key_hint("Ctrl+L", "Clear"));
                    if self.chat_focused_context.is_some() {
                        left_spans.extend(theme::key_hint("Ctrl+X", "Detach"));
                    }
                    left_spans.extend(theme::key_hint("Esc", "Nav"));
                    left_spans.extend(theme::key_hint("F11", "Full"));
                    if w >= 132 {
                        left_spans.extend(theme::key_hint("Tab", "Next Tab"));
                    }
                } else {
                    left_spans.extend(theme::key_hint("i/Enter", "Type"));
                    left_spans.extend(theme::key_hint("F1-F4", if w >= 120 { "Quick Ask" } else { "Quick" }));
                    if w >= 120 {
                        left_spans.extend(theme::key_hint("j/k", "Scroll"));
                        left_spans.extend(theme::key_hint("e", "ExpList"));
                    }
                    left_spans.extend(theme::key_hint("E", "ExpAll"));
                    left_spans.extend(theme::key_hint("F11", "Full"));
                    left_spans.extend(theme::key_hint("?", "Help"));
                    left_spans.extend(theme::key_hint("q", "Quit"));
                }
            }
            ActiveTab::Settings => {
                if self.settings_editing {
                    left_spans.extend(theme::key_hint("Enter", "Commit"));
                    left_spans.extend(theme::key_hint("Esc", "Cancel"));
                    left_spans.extend(theme::key_hint("Ctrl+U", "Clear"));
                    left_spans.extend(theme::key_hint("←/→", "Cursor"));
                    left_spans.extend(theme::key_hint("F11", "Full"));
                } else if w >= 122 {
                    left_spans.extend(theme::key_hint("Enter", "Edit/Toggle"));
                    left_spans.extend(theme::key_hint("←/→", "Cycle"));
                    left_spans.extend(theme::key_hint("Ctrl+S", "Save"));
                    left_spans.extend(theme::key_hint("d", "Scan"));
                    left_spans.extend(theme::key_hint("T", "Alert"));
                    left_spans.extend(theme::key_hint("R", "Defaults"));
                    left_spans.extend(theme::key_hint("u", "Revert"));
                    left_spans.extend(theme::key_hint("A", "Admin"));
                    left_spans.extend(theme::key_hint("F11", "Full"));
                    left_spans.extend(theme::key_hint("?", "Help"));
                } else {
                    left_spans.extend(theme::key_hint("Enter", "Edit"));
                    left_spans.extend(theme::key_hint("Ctrl+S", "Save"));
                    left_spans.extend(theme::key_hint("d", "Scan"));
                    left_spans.extend(theme::key_hint("T", "Alert"));
                    left_spans.extend(theme::key_hint("R", "Reset"));
                    left_spans.extend(theme::key_hint("A", "Admin"));
                    left_spans.extend(theme::key_hint("F11", "Full"));
                }
            }
        }

        if !right_spans.is_empty() {
            let cols = Layout::default()
                .direction(LayoutDirection::Horizontal)
                .constraints([Constraint::Min(10), Constraint::Length(right_w)])
                .split(area);

            frame.render_widget(
                Paragraph::new(Line::from(left_spans)).style(Style::default().bg(theme::BG_HEADER)),
                cols[0],
            );
            frame.render_widget(
                Paragraph::new(Line::from(right_spans))
                    .alignment(Alignment::Right)
                    .style(Style::default().bg(theme::BG_HEADER)),
                cols[1],
            );
        } else {
            frame.render_widget(
                Paragraph::new(Line::from(left_spans)).style(Style::default().bg(theme::BG_HEADER)),
                area,
            );
        }
    }

    // -----------------------------------------------------------------------
    // Internal Navigation & Action Helpers
    // -----------------------------------------------------------------------

    fn inspect_or_dismiss_threat_alert(&mut self, snapshot: &AppSnapshot) {
        let Some(alert) = self.active_threat_alert.take() else {
            return;
        };
        if alert.is_preview {
            self.set_toast("Dismissed preview alert");
            return;
        }
        self.switch_tab(ActiveTab::ThreatQueue);
        self.unlock_queue();
        if !matches!(self.queue_filter, QueueFilter::All | QueueFilter::Threats) {
            self.queue_filter = QueueFilter::All;
        }
        if let Some(target_id) = alert.queue_id {
            let mut indices = views::filtered_queue_indices(
                &snapshot.queue,
                self.queue_filter,
                self.queue_sort,
                &self.search_query,
            );
            let mut found_pos = indices
                .iter()
                .position(|&idx| snapshot.queue[idx].id == target_id);
            if found_pos.is_none() && !self.search_query.is_empty() {
                self.search_query.clear();
                indices = views::filtered_queue_indices(
                    &snapshot.queue,
                    self.queue_filter,
                    self.queue_sort,
                    &self.search_query,
                );
                found_pos = indices
                    .iter()
                    .position(|&idx| snapshot.queue[idx].id == target_id);
            }
            if let Some(pos) = found_pos {
                self.queue_table.select(Some(pos));
                self.show_detail_modal = true;
                self.detail_scroll = 0;
                self.set_toast(format!("Inspecting Threat #{}", target_id));
            } else {
                self.set_toast("Opened Threat Queue");
            }
        } else {
            self.set_toast("Opened Threat Queue");
        }
    }

    fn acknowledge_threat_alert(&mut self) -> bool {
        if let Some(alert) = self.active_threat_alert.take() {
            if alert.is_preview {
                self.set_toast("Dismissed preview alert");
            } else {
                self.set_toast("Acknowledged threat alert");
            }
            true
        } else {
            false
        }
    }

    fn switch_tab(&mut self, tab: ActiveTab) {
        self.active_tab = tab;
        self.show_detail_modal = false;
        self.detail_scroll = 0;
        self.cancel_settings_edit();
        if tab == ActiveTab::AiChat {
            self.chat_input_focused = true;
            self.chat_unread = false;
        } else {
            self.chat_input_focused = false;
        }
        if tab == ActiveTab::Settings && !self.settings_discovery_done {
            self.run_settings_discovery(false);
        }
    }

    fn sync_stream_paused_flag(&mut self) {
        self.stream_paused = self.stream_is_frozen();
    }

    fn cycle_scroll_speed(&mut self) {
        self.scroll_speed = self.scroll_speed.next();
        self.set_toast(format!(
            "Scroll speed: {} (press S to switch; hold Shift+↑/↓ or J/K for {}x boost)",
            self.scroll_speed.label(),
            self.scroll_speed.boosted_step(),
        ));
    }

    fn effective_scroll_step(&self, modifiers: KeyModifiers) -> isize {
        if is_fast_modifier(modifiers) {
            self.scroll_speed.boosted_step()
        } else {
            self.scroll_speed.step()
        }
    }

    /// Exact single-page step (visible rows minus 1 overlap row) for PageUp/PageDown.
    fn active_page_step(&self) -> isize {
        match self.active_tab {
            ActiveTab::Dashboard => {
                if self.dashboard_feed_height > 1 {
                    (self.dashboard_feed_height - 1) as isize
                } else if self.dashboard_feed_height == 1 {
                    1
                } else {
                    10
                }
            }
            ActiveTab::ThreatQueue
            | ActiveTab::Origins
            | ActiveTab::Destinations
            | ActiveTab::Errors
            | ActiveTab::LiveStream => {
                if self.table_body_area.height > 1 {
                    (self.table_body_area.height - 1) as isize
                } else if self.table_body_area.height == 1 {
                    1
                } else {
                    10
                }
            }
            ActiveTab::AiChat => self.chat_page_step() as isize,
            ActiveTab::Settings => {
                if self.settings_layout.list_viewport_height > 1 {
                    (self.settings_layout.list_viewport_height - 1) as isize
                } else if self.settings_layout.list_viewport_height == 1 {
                    1
                } else {
                    10
                }
            }
        }
    }

    fn chat_page_step(&self) -> u16 {
        if self.chat_layout.transcript_area.height > 3 {
            self.chat_layout.transcript_area.height - 3
        } else {
            8
        }
    }

    fn detail_page_step(&self) -> u16 {
        if self.last_viewport_height > 10 {
            let popup_h = (self.last_viewport_height as u32 * 80 / 100) as u16;
            popup_h.saturating_sub(4).max(8)
        } else {
            8
        }
    }

    fn unlock_queue(&mut self) {
        self.frozen_queue = None;
        self.frozen_queue_verified_ids.clear();
    }

    fn reset_active_selection(&mut self) {
        match self.active_tab {
            ActiveTab::Dashboard => {
                self.dashboard_feed_scroll = 0;
                self.frozen_dashboard_feed = None;
            }
            ActiveTab::ThreatQueue => {
                self.queue_table.select(Some(0));
                self.unlock_queue();
            }
            ActiveTab::Origins => {
                self.origins_table.select(Some(0));
                self.frozen_origins = None;
            }
            ActiveTab::Destinations => {
                self.destinations_table.select(Some(0));
                self.frozen_destinations = None;
            }
            ActiveTab::Errors => {
                self.errors_table.select(Some(0));
                self.frozen_errors = None;
            }
            ActiveTab::LiveStream => {
                self.stream_table.select(Some(0));
                self.stream_scroll_locked = false;
                if !self.stream_manual_paused {
                    self.frozen_stream = None;
                }
                self.sync_stream_paused_flag();
            }
            ActiveTab::AiChat => {}
            ActiveTab::Settings => {
                self.settings_selected = 0;
                self.settings_scroll = 0;
            }
        }
    }

    fn active_table_state_mut(&mut self) -> Option<&mut TableState> {
        match self.active_tab {
            ActiveTab::Dashboard | ActiveTab::AiChat | ActiveTab::Settings => None,
            ActiveTab::ThreatQueue => Some(&mut self.queue_table),
            ActiveTab::Origins => Some(&mut self.origins_table),
            ActiveTab::Destinations => Some(&mut self.destinations_table),
            ActiveTab::Errors => Some(&mut self.errors_table),
            ActiveTab::LiveStream => Some(&mut self.stream_table),
        }
    }

    fn active_queue<'a>(&'a self, snapshot: &'a AppSnapshot) -> &'a [QueueItem] {
        if snapshot.queue.is_empty() {
            return &[];
        }
        self.frozen_queue.as_deref().unwrap_or(&snapshot.queue)
    }

    fn active_origins<'a>(&'a self, snapshot: &'a AppSnapshot) -> &'a [EndpointRecord] {
        if snapshot.origins.is_empty() {
            return &[];
        }
        self.frozen_origins.as_deref().unwrap_or(&snapshot.origins)
    }

    fn active_destinations<'a>(&'a self, snapshot: &'a AppSnapshot) -> &'a [EndpointRecord] {
        if snapshot.destinations.is_empty() {
            return &[];
        }
        self.frozen_destinations
            .as_deref()
            .unwrap_or(&snapshot.destinations)
    }

    fn active_errors<'a>(&'a self, snapshot: &'a AppSnapshot) -> &'a [NetworkError] {
        if snapshot.errors.is_empty() {
            return &[];
        }
        self.frozen_errors.as_deref().unwrap_or(&snapshot.errors)
    }

    fn active_stream<'a>(&'a self, snapshot: &'a AppSnapshot) -> &'a [TrafficEvent] {
        self.frozen_stream
            .as_deref()
            .unwrap_or(&snapshot.live_stream)
    }

    fn stream_freeze_mode(&self, snapshot: &AppSnapshot) -> views::StreamFreezeMode {
        if !self.stream_is_frozen() {
            return views::StreamFreezeMode::Live;
        }
        let new_events = self
            .frozen_stream
            .as_deref()
            .map(|frozen| count_new_stream_events(&snapshot.live_stream, frozen))
            .unwrap_or(0);
        if self.stream_manual_paused {
            views::StreamFreezeMode::ManualPaused { new_events }
        } else {
            views::StreamFreezeMode::ScrollLocked { new_events }
        }
    }

    fn sync_active_tab_scroll_lock(&mut self, snapshot: &AppSnapshot, selected: usize) {
        match self.active_tab {
            ActiveTab::Dashboard | ActiveTab::AiChat | ActiveTab::Settings => {}
            ActiveTab::ThreatQueue => {
                if selected > 0 {
                    if self.frozen_queue.is_none() {
                        self.frozen_queue = Some(snapshot.queue.clone());
                        self.frozen_queue_verified_ids.clear();
                    }
                } else {
                    self.unlock_queue();
                }
            }
            ActiveTab::Origins => {
                if selected > 0 {
                    if self.frozen_origins.is_none() {
                        self.frozen_origins = Some(snapshot.origins.clone());
                    }
                } else {
                    self.frozen_origins = None;
                }
            }
            ActiveTab::Destinations => {
                if selected > 0 {
                    if self.frozen_destinations.is_none() {
                        self.frozen_destinations = Some(snapshot.destinations.clone());
                    }
                } else {
                    self.frozen_destinations = None;
                }
            }
            ActiveTab::Errors => {
                if selected > 0 {
                    if self.frozen_errors.is_none() {
                        self.frozen_errors = Some(snapshot.errors.clone());
                    }
                } else {
                    self.frozen_errors = None;
                }
            }
            ActiveTab::LiveStream => {
                if selected > 0 {
                    self.stream_scroll_locked = true;
                    if self.frozen_stream.is_none() {
                        self.frozen_stream = Some(snapshot.live_stream.clone());
                    }
                } else {
                    self.stream_scroll_locked = false;
                    if !self.stream_manual_paused {
                        self.frozen_stream = None;
                    }
                }
                self.sync_stream_paused_flag();
            }
        }
    }

    fn active_list_len(&self, snapshot: &AppSnapshot) -> usize {
        match self.active_tab {
            ActiveTab::Dashboard | ActiveTab::AiChat => 0,
            ActiveTab::Settings => settings::SETTING_FIELDS.len(),
            ActiveTab::ThreatQueue => views::filtered_queue_indices(
                self.active_queue(snapshot),
                self.queue_filter,
                self.queue_sort,
                &self.search_query,
            )
            .len(),
            ActiveTab::Origins => views::filtered_endpoint_indices(
                self.active_origins(snapshot),
                self.origins_sort,
                &self.search_query,
            )
            .len(),
            ActiveTab::Destinations => views::filtered_endpoint_indices(
                self.active_destinations(snapshot),
                self.destinations_sort,
                &self.search_query,
            )
            .len(),
            ActiveTab::Errors => {
                views::filtered_error_indices(self.active_errors(snapshot), &self.search_query)
                    .len()
            }
            ActiveTab::LiveStream => {
                views::filtered_stream_indices(self.active_stream(snapshot), &self.search_query)
                    .len()
            }
        }
    }

    fn move_selection(&mut self, snapshot: &AppSnapshot, delta: isize) {
        if self.active_tab == ActiveTab::Settings {
            let max_idx = settings::SETTING_FIELDS.len().saturating_sub(1) as isize;
            let cur = self.settings_selected.min(max_idx as usize) as isize;
            self.settings_selected = (cur + delta).clamp(0, max_idx) as usize;
            return;
        }
        if self.active_tab == ActiveTab::Dashboard {
            let live_feed = if self.frozen_dashboard_feed.is_none() {
                Some(dashboard::build_dashboard_feed(snapshot))
            } else {
                None
            };
            let len = self
                .frozen_dashboard_feed
                .as_deref()
                .or(live_feed.as_deref())
                .map(|f| dashboard::filter_dashboard_feed(f, self.dashboard_feed_filter).len())
                .unwrap_or(0);
            if len == 0 {
                self.dashboard_feed_scroll = 0;
                self.frozen_dashboard_feed = None;
                return;
            }
            let current = self.dashboard_feed_scroll.min(len - 1) as isize;
            let next = (current + delta).clamp(0, (len - 1) as isize) as usize;
            self.dashboard_feed_scroll = next;
            if next > 0 {
                if self.frozen_dashboard_feed.is_none() {
                    self.frozen_dashboard_feed = live_feed;
                }
            } else {
                self.frozen_dashboard_feed = None;
            }
            return;
        }

        let len = self.active_list_len(snapshot);
        if len == 0 {
            if let Some(st) = self.active_table_state_mut() {
                st.select(None);
            }
            self.sync_active_tab_scroll_lock(snapshot, 0);
            return;
        }
        let next = if let Some(st) = self.active_table_state_mut() {
            let current = st.selected().unwrap_or(0).min(len - 1) as isize;
            let n = (current + delta).clamp(0, (len - 1) as isize) as usize;
            st.select(Some(n));
            Some(n)
        } else {
            None
        };
        if let Some(n) = next {
            self.sync_active_tab_scroll_lock(snapshot, n);
            if n == 0 {
                let live_len = self.active_list_len(snapshot);
                if let Some(st) = self.active_table_state_mut() {
                    st.select(if live_len > 0 { Some(0) } else { None });
                }
            }
        }
    }

    fn jump_top(&mut self, snapshot: &AppSnapshot) {
        if self.active_tab == ActiveTab::Settings {
            self.settings_selected = 0;
            self.settings_scroll = 0;
            return;
        }
        if self.active_tab == ActiveTab::Dashboard {
            self.dashboard_feed_scroll = 0;
            self.frozen_dashboard_feed = None;
            return;
        }
        self.sync_active_tab_scroll_lock(snapshot, 0);
        let len = self.active_list_len(snapshot);
        if let Some(st) = self.active_table_state_mut() {
            st.select(if len > 0 { Some(0) } else { None });
        }
    }

    fn jump_bottom(&mut self, snapshot: &AppSnapshot) {
        if self.active_tab == ActiveTab::Settings {
            self.settings_selected = settings::SETTING_FIELDS.len().saturating_sub(1);
            return;
        }
        if self.active_tab == ActiveTab::Dashboard {
            let live_feed = if self.frozen_dashboard_feed.is_none() {
                Some(dashboard::build_dashboard_feed(snapshot))
            } else {
                None
            };
            let len = self
                .frozen_dashboard_feed
                .as_deref()
                .or(live_feed.as_deref())
                .map(|f| dashboard::filter_dashboard_feed(f, self.dashboard_feed_filter).len())
                .unwrap_or(0);
            if len > 1 {
                self.dashboard_feed_scroll = len - 1;
                if self.frozen_dashboard_feed.is_none() {
                    self.frozen_dashboard_feed = live_feed;
                }
            } else {
                self.dashboard_feed_scroll = 0;
                self.frozen_dashboard_feed = None;
            }
            return;
        }

        let len = self.active_list_len(snapshot);
        if len > 0 {
            let target = len - 1;
            if let Some(st) = self.active_table_state_mut() {
                st.select(Some(target));
            }
            self.sync_active_tab_scroll_lock(snapshot, target);
        } else {
            if let Some(st) = self.active_table_state_mut() {
                st.select(None);
            }
            self.sync_active_tab_scroll_lock(snapshot, 0);
        }
    }

    fn selected_queue_item<'a>(&'a self, snapshot: &'a AppSnapshot) -> Option<&'a crate::types::QueueItem> {
        let queue = self.active_queue(snapshot);
        let indices = views::filtered_queue_indices(
            queue,
            self.queue_filter,
            self.queue_sort,
            &self.search_query,
        );
        if indices.is_empty() {
            return None;
        }
        let pos = self.queue_table.selected().unwrap_or(0).min(indices.len() - 1);
        Some(&queue[indices[pos]])
    }

    fn top_urgent_queue_item<'a>(
        &self,
        snapshot: &'a AppSnapshot,
    ) -> Option<&'a crate::types::QueueItem> {
        snapshot
            .queue
            .iter()
            .filter(|q| {
                !matches!(
                    q.verdict,
                    TrustVerdict::VerifiedBenign | TrustVerdict::Dismissed
                )
            })
            .max_by(|a, b| {
                a.verdict
                    .severity_rank()
                    .cmp(&b.verdict.severity_rank())
                    .then_with(|| a.risk_score.cmp(&b.risk_score))
                    .then_with(|| a.last_seen.cmp(&b.last_seen))
            })
            .or_else(|| snapshot.queue.first())
    }

    fn resolve_detail_target<'a>(&'a self, snapshot: &'a AppSnapshot) -> Option<DetailTarget<'a>> {
        match self.active_tab {
            ActiveTab::Dashboard => self.top_urgent_queue_item(snapshot).map(DetailTarget::Queue),
            ActiveTab::ThreatQueue => self.selected_queue_item(snapshot).map(DetailTarget::Queue),
            ActiveTab::Origins => {
                let origins = self.active_origins(snapshot);
                let indices = views::filtered_endpoint_indices(
                    origins,
                    self.origins_sort,
                    &self.search_query,
                );
                if indices.is_empty() {
                    return None;
                }
                let pos = self.origins_table.selected().unwrap_or(0).min(indices.len() - 1);
                Some(DetailTarget::Endpoint {
                    kind: "Origin Endpoint",
                    record: &origins[indices[pos]],
                })
            }
            ActiveTab::Destinations => {
                let destinations = self.active_destinations(snapshot);
                let indices = views::filtered_endpoint_indices(
                    destinations,
                    self.destinations_sort,
                    &self.search_query,
                );
                if indices.is_empty() {
                    return None;
                }
                let pos = self
                    .destinations_table
                    .selected()
                    .unwrap_or(0)
                    .min(indices.len() - 1);
                Some(DetailTarget::Endpoint {
                    kind: "Destination Endpoint",
                    record: &destinations[indices[pos]],
                })
            }
            ActiveTab::Errors => {
                let errors = self.active_errors(snapshot);
                let indices = views::filtered_error_indices(errors, &self.search_query);
                if indices.is_empty() {
                    return None;
                }
                let pos = self.errors_table.selected().unwrap_or(0).min(indices.len() - 1);
                Some(DetailTarget::Error(&errors[indices[pos]]))
            }
            ActiveTab::LiveStream => {
                let events = self.active_stream(snapshot);
                let indices = views::filtered_stream_indices(events, &self.search_query);
                if indices.is_empty() {
                    return None;
                }
                let pos = self.stream_table.selected().unwrap_or(0).min(indices.len() - 1);
                Some(DetailTarget::Stream(&events[indices[pos]]))
            }
            ActiveTab::AiChat | ActiveTab::Settings => None,
        }
    }

    fn dispatch_queue_action(
        &mut self,
        snapshot: &AppSnapshot,
        action: QueueActionKind,
    ) -> UiCommand {
        let (id, was_verified, was_flagged, was_dismissed) = {
            let target = match self.active_tab {
                ActiveTab::ThreatQueue => self.selected_queue_item(snapshot),
                ActiveTab::Dashboard if self.show_detail_modal => {
                    self.top_urgent_queue_item(snapshot)
                }
                _ => None,
            };
            let Some(item) = target else {
                return UiCommand::None;
            };
            (
                item.id,
                item.user_verified || item.verdict == TrustVerdict::VerifiedBenign,
                item.user_flagged
                    || (item.verdict == TrustVerdict::Threat
                        && snapshot.flagged_threat_ips.contains(&item.key.remote_ip)),
                item.verdict == TrustVerdict::Dismissed,
            )
        };

        if self.active_tab == ActiveTab::ThreatQueue {
            self.apply_queue_action_to_frozen(id, action, snapshot);
        }

        match action {
            QueueActionKind::Verify => {
                self.set_toast(if was_verified {
                    format!("Reverted VERIFIED marking on queue #{}", id)
                } else {
                    format!("Marked queue #{} as VERIFIED (press [v]/[u] to revert)", id)
                });
                UiCommand::Action(UserAction::VerifyQueueItem(id))
            }
            QueueActionKind::Flag => {
                self.set_toast(if was_flagged {
                    format!("Reverted THREAT flag on queue #{}", id)
                } else {
                    format!("Flagged queue #{} as THREAT (press [f]/[u] to revert)", id)
                });
                UiCommand::Action(UserAction::FlagThreatQueueItem(id))
            }
            QueueActionKind::Dismiss => {
                self.set_toast(if was_dismissed {
                    format!("Restored dismissed queue #{}", id)
                } else {
                    format!("Dismissed queue #{} (press [d]/[u] to restore)", id)
                });
                UiCommand::Action(UserAction::DismissQueueItem(id))
            }
            QueueActionKind::Revert => {
                self.set_toast(format!("Reverted user marking on queue #{}", id));
                UiCommand::Action(UserAction::RevertQueueItem(id))
            }
            QueueActionKind::Reassess => {
                self.set_toast(format!("Queued #{} for autonomous AI re-check", id));
                UiCommand::Action(UserAction::ReassessQueueItem(id))
            }
        }
    }

    fn dispatch_endpoint_action(
        &mut self,
        snapshot: &AppSnapshot,
        action: EndpointActionKind,
    ) -> UiCommand {
        let ep_opt = match self.active_tab {
            ActiveTab::Origins => {
                let origins = self.active_origins(snapshot);
                let indices = views::filtered_endpoint_indices(
                    origins,
                    self.origins_sort,
                    &self.search_query,
                );
                indices
                    .get(self.origins_table.selected().unwrap_or(0))
                    .map(|&i| origins[i].clone())
            }
            ActiveTab::Destinations => {
                let dests = self.active_destinations(snapshot);
                let indices = views::filtered_endpoint_indices(
                    dests,
                    self.destinations_sort,
                    &self.search_query,
                );
                indices
                    .get(self.destinations_table.selected().unwrap_or(0))
                    .map(|&i| dests[i].clone())
            }
            _ => None,
        };
        let Some(ep) = ep_opt else {
            return UiCommand::None;
        };
        let ip = ep.ip;
        match action {
            EndpointActionKind::ToggleVerify => {
                self.set_toast(if ep.user_verified {
                    format!("Reverted verification on IP {}", ip)
                } else {
                    format!("Verified & allowlisted IP {} (press [v]/[u] to revert)", ip)
                });
                UiCommand::Action(UserAction::ToggleEndpointVerify(ip))
            }
            EndpointActionKind::ToggleFlag => {
                let flagged = snapshot.flagged_threat_ips.contains(&ip);
                self.set_toast(if flagged {
                    format!("Reverted THREAT flag on IP {}", ip)
                } else {
                    format!("Flagged IP {} as THREAT (press [f]/[u] to revert)", ip)
                });
                UiCommand::Action(UserAction::ToggleEndpointFlag(ip))
            }
            EndpointActionKind::Revert => {
                self.set_toast(format!("Reverted markings on IP {}", ip));
                UiCommand::Action(UserAction::RevertEndpointMarking(ip))
            }
        }
    }

    fn apply_queue_action_to_frozen(
        &mut self,
        id: u64,
        action: QueueActionKind,
        snapshot: &AppSnapshot,
    ) {
        let Some(fq) = self.frozen_queue.as_mut() else {
            return;
        };
        if let Some(item) = fq.iter_mut().find(|item| item.id == id) {
            let restore_baseline = |it: &mut QueueItem| {
                let (rv, rr) = if let (Some(pv), Some(pr)) = (it.prior_verdict, it.prior_risk_score)
                {
                    if !matches!(pv, TrustVerdict::Dismissed | TrustVerdict::VerifiedBenign) {
                        (pv, pr)
                    } else {
                        (
                            if it.heuristic_score >= 75 {
                                TrustVerdict::Threat
                            } else if it.heuristic_score >= 45 {
                                TrustVerdict::Suspicious
                            } else {
                                TrustVerdict::Unverified
                            },
                            it.heuristic_score,
                        )
                    }
                } else {
                    let h = it.heuristic_score;
                    let v = if h >= 75 {
                        TrustVerdict::Threat
                    } else if h >= 45 {
                        TrustVerdict::Suspicious
                    } else {
                        TrustVerdict::Unverified
                    };
                    (v, h)
                };
                it.verdict = rv;
                it.risk_score = rr;
                it.user_verified = false;
                it.user_flagged = false;
                it.prior_verdict = None;
                it.prior_risk_score = None;
            };
            let capture_prior = |it: &mut QueueItem| {
                if it.prior_verdict.is_none()
                    && !matches!(
                        it.verdict,
                        TrustVerdict::Dismissed | TrustVerdict::VerifiedBenign
                    )
                    && !it.user_flagged
                    && !it.user_verified
                {
                    it.prior_verdict = Some(it.verdict);
                    it.prior_risk_score = Some(it.risk_score);
                }
            };

            match action {
                QueueActionKind::Verify => {
                    if item.user_verified || item.verdict == TrustVerdict::VerifiedBenign {
                        restore_baseline(item);
                        item.user_note = Some("Verification reverted by operator".to_string());
                    } else {
                        capture_prior(item);
                        item.verdict = TrustVerdict::VerifiedBenign;
                        item.risk_score = 0;
                        item.user_verified = true;
                        item.user_flagged = false;
                        item.user_note = Some("Verified & allowlisted by operator".to_string());
                    }
                }
                QueueActionKind::Flag => {
                    let flagged = item.user_flagged
                        || (item.verdict == TrustVerdict::Threat
                            && snapshot.flagged_threat_ips.contains(&item.key.remote_ip));
                    if flagged {
                        restore_baseline(item);
                        item.user_note = Some("Threat flag reverted by operator".to_string());
                    } else {
                        capture_prior(item);
                        item.verdict = TrustVerdict::Threat;
                        item.risk_score = item.risk_score.max(90);
                        item.user_flagged = true;
                        item.user_verified = false;
                        item.user_note = Some("Flagged as Threat by operator".to_string());
                    }
                }
                QueueActionKind::Dismiss => {
                    if item.verdict == TrustVerdict::Dismissed {
                        if item.user_verified {
                            item.verdict = TrustVerdict::VerifiedBenign;
                            item.risk_score = 0;
                        } else if item.user_flagged {
                            item.verdict = TrustVerdict::Threat;
                            item.risk_score = item.risk_score.max(90);
                        } else if let (Some(pv), Some(pr)) = (item.prior_verdict, item.prior_risk_score) {
                            item.verdict = pv;
                            item.risk_score = pr;
                            item.prior_verdict = None;
                            item.prior_risk_score = None;
                        } else {
                            restore_baseline(item);
                        }
                        item.user_note = Some("Restored from Dismissed by operator".to_string());
                    } else {
                        if item.prior_verdict.is_none() {
                            item.prior_verdict = Some(item.verdict);
                            item.prior_risk_score = Some(item.risk_score);
                        }
                        item.verdict = TrustVerdict::Dismissed;
                        item.user_note = Some("Dismissed by operator".to_string());
                    }
                }
                QueueActionKind::Revert => {
                    if item.verdict == TrustVerdict::Dismissed {
                        if item.user_verified {
                            item.verdict = TrustVerdict::VerifiedBenign;
                            item.risk_score = 0;
                        } else if item.user_flagged {
                            item.verdict = TrustVerdict::Threat;
                            item.risk_score = item.risk_score.max(90);
                        } else if let (Some(pv), Some(pr)) = (item.prior_verdict, item.prior_risk_score) {
                            item.verdict = pv;
                            item.risk_score = pr;
                            item.prior_verdict = None;
                            item.prior_risk_score = None;
                        } else {
                            restore_baseline(item);
                        }
                    } else if item.has_user_marking() {
                        restore_baseline(item);
                    }
                    item.user_note = Some("Marking reverted by operator".to_string());
                }
                QueueActionKind::Reassess => {
                    item.verdict = TrustVerdict::PendingAi;
                }
            }
        }

        let remaining_len = views::filtered_queue_indices(
            fq,
            self.queue_filter,
            self.queue_sort,
            &self.search_query,
        )
        .len();
        if remaining_len == 0 {
            self.queue_table.select(None);
            self.unlock_queue();
        } else {
            let pos = self
                .queue_table
                .selected()
                .unwrap_or(0)
                .min(remaining_len - 1);
            self.queue_table.select(Some(pos));
            if pos == 0 {
                self.unlock_queue();
            }
        }
    }

    fn clear_dismissed_in_frozen_queue(&mut self) {
        let Some(fq) = self.frozen_queue.as_mut() else {
            return;
        };
        for item in fq.iter().filter(|i| i.verdict == TrustVerdict::Dismissed) {
            if !self.frozen_queue_verified_ids.contains(&item.id) {
                self.frozen_queue_verified_ids.push(item.id);
            }
        }
        fq.retain(|item| item.verdict != TrustVerdict::Dismissed);
        let remaining_len = views::filtered_queue_indices(
            fq,
            self.queue_filter,
            self.queue_sort,
            &self.search_query,
        )
        .len();
        if remaining_len == 0 {
            self.queue_table.select(None);
            self.unlock_queue();
        } else {
            let pos = self
                .queue_table
                .selected()
                .unwrap_or(0)
                .min(remaining_len - 1);
            self.queue_table.select(Some(pos));
            if pos == 0 {
                self.unlock_queue();
            }
        }
    }

    fn dispatch_promote_stream(&mut self, snapshot: &AppSnapshot) -> UiCommand {
        let events = self.active_stream(snapshot);
        let indices = views::filtered_stream_indices(events, &self.search_query);
        if indices.is_empty() {
            return UiCommand::None;
        }
        let pos = self.stream_table.selected().unwrap_or(0).min(indices.len() - 1);
        let id = events[indices[pos]].id;
        self.set_toast(format!("Promoted live event #{} to Threat Queue", id));
        UiCommand::Action(UserAction::PromoteStreamEventToQueue(id))
    }

    fn dispatch_export_active_list(&mut self) -> UiCommand {
        let target = match self.active_tab {
            ActiveTab::ThreatQueue => {
                self.set_toast(format!(
                    "Exporting Threat Queue ({} / {})...",
                    self.queue_filter.label(),
                    self.queue_sort.label()
                ));
                ExportListTarget::ThreatQueue {
                    filter: self.queue_filter.into(),
                    sort: self.queue_sort.into(),
                    search: self.search_query.clone(),
                }
            }
            ActiveTab::Origins => {
                self.set_toast(format!(
                    "Exporting Origins sorted by {}...",
                    self.origins_sort.label()
                ));
                ExportListTarget::Origins {
                    sort: self.origins_sort.into(),
                    search: self.search_query.clone(),
                }
            }
            ActiveTab::Destinations => {
                self.set_toast(format!(
                    "Exporting Destinations sorted by {}...",
                    self.destinations_sort.label()
                ));
                ExportListTarget::Destinations {
                    sort: self.destinations_sort.into(),
                    search: self.search_query.clone(),
                }
            }
            ActiveTab::Errors => {
                self.set_toast("Exporting Errors catalog...");
                ExportListTarget::Errors {
                    search: self.search_query.clone(),
                }
            }
            ActiveTab::LiveStream => {
                self.set_toast("Exporting Live Stream events...");
                ExportListTarget::LiveStream {
                    search: self.search_query.clone(),
                }
            }
            ActiveTab::Dashboard | ActiveTab::AiChat | ActiveTab::Settings => {
                return self.dispatch_export_all_lists();
            }
        };
        UiCommand::Action(UserAction::ExportList(target))
    }

    fn dispatch_export_all_lists(&mut self) -> UiCommand {
        self.set_toast("Exporting all sorted threat lists & catalogs...");
        UiCommand::Action(UserAction::ExportList(
            ExportListTarget::AllSortedThreatLists {
                queue_sort: self.queue_sort.into(),
                endpoint_sort: self.destinations_sort.into(),
            },
        ))
    }

    fn dispatch_export_selected_item(&mut self, snapshot: &AppSnapshot) -> UiCommand {
        let target = match self.resolve_detail_target(snapshot) {
            Some(DetailTarget::Queue(item)) => {
                let id = item.id;
                self.set_toast(format!("Exporting queue item #{}...", id));
                Some(ExportItemTarget::QueueItem(id))
            }
            Some(DetailTarget::Endpoint { kind, record }) => {
                let ip = record.ip;
                if kind.starts_with("Origin") {
                    self.set_toast(format!("Exporting origin {}...", ip));
                    Some(ExportItemTarget::Origin(ip))
                } else {
                    self.set_toast(format!("Exporting destination {}...", ip));
                    Some(ExportItemTarget::Destination(ip))
                }
            }
            Some(DetailTarget::Error(err)) => {
                let id = err.id;
                self.set_toast(format!("Exporting error #{}...", id));
                Some(ExportItemTarget::Error(id))
            }
            Some(DetailTarget::Stream(ev)) => {
                let id = ev.id;
                self.set_toast(format!("Exporting stream event #{}...", id));
                Some(ExportItemTarget::StreamEvent(id))
            }
            None => None,
        };

        match target {
            Some(item_target) => UiCommand::Action(UserAction::ExportItem(item_target)),
            None => {
                self.set_toast("No item selected to export");
                UiCommand::None
            }
        }
    }

    // -----------------------------------------------------------------------
    // AI Chat Input, Submission & Context Helpers
    // -----------------------------------------------------------------------

    fn next_chat_msg_id(&mut self) -> u64 {
        let id = self.chat_next_msg_id;
        self.chat_next_msg_id = self.chat_next_msg_id.wrapping_add(1).max(1);
        id
    }

    fn next_chat_request_id(&mut self) -> u64 {
        let id = self.chat_next_request_id;
        self.chat_next_request_id = self.chat_next_request_id.wrapping_add(1).max(1);
        id
    }

    fn submit_chat_input(&mut self) -> UiCommand {
        let prompt = self.chat_input.trim().to_string();
        if prompt.is_empty() {
            return UiCommand::None;
        }
        if self.chat_in_flight {
            self.set_toast("Waiting for current AI response...");
            return UiCommand::None;
        }
        self.chat_input.clear();
        self.chat_cursor = 0;
        self.dispatch_chat_prompt(prompt)
    }

    fn submit_quick_prompt(&mut self, idx: usize) -> UiCommand {
        let Some((_, prompt)) = chat::QUICK_PROMPTS.get(idx) else {
            return UiCommand::None;
        };
        if self.chat_in_flight {
            self.set_toast("Waiting for current AI response...");
            return UiCommand::None;
        }
        self.dispatch_chat_prompt((*prompt).to_string())
    }

    fn dispatch_chat_prompt(&mut self, prompt: String) -> UiCommand {
        // Collect prior conversation turns (excluding system error notices) before adding this prompt,
        // preserving attached item summaries on prior user turns for multi-turn follow-ups.
        let history: Vec<(ChatRole, String)> = self
            .chat_messages
            .iter()
            .filter(|m| matches!(m.role, ChatRole::User | ChatRole::Assistant))
            .rev()
            .take(12)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .map(|m| {
                let text = match (m.role, m.attached_item.as_deref()) {
                    (ChatRole::User, Some(att)) if !att.trim().is_empty() => {
                        format!("[Attached: {}]\n{}", att, m.content)
                    }
                    _ => m.content.clone(),
                };
                (m.role, text)
            })
            .collect();

        let focused_summary = self.chat_focused_context.clone();
        let msg_id = self.next_chat_msg_id();
        self.chat_messages.push(ChatMessage {
            id: msg_id,
            timestamp: Utc::now(),
            role: ChatRole::User,
            content: prompt.clone(),
            latency_ms: None,
            model_name: None,
            tools_used: Vec::new(),
            attached_item: focused_summary.clone(),
        });

        self.chat_in_flight = true;
        self.chat_scroll_from_bottom = 0;
        self.chat_pinned_scroll_top = None;
        self.chat_new_below = false;
        let request_id = self.next_chat_request_id();

        UiCommand::SendChat {
            request_id,
            prompt,
            history,
            focused_summary,
        }
    }

    fn clear_chat_history(&mut self) {
        self.chat_messages.clear();
        self.chat_scroll_from_bottom = 0;
        self.chat_max_scroll = 0;
        self.chat_pinned_scroll_top = None;
        self.chat_new_below = false;
        self.chat_unread = false;
        self.set_toast("Cleared AI chat conversation");
    }

    fn detach_chat_context(&mut self) {
        if self.chat_focused_context.take().is_some() {
            self.set_toast("Detached focused item from AI Chat");
        }
    }

    fn scroll_chat_up(&mut self, lines: u16) {
        if let Some(pinned) = self.chat_pinned_scroll_top {
            self.chat_pinned_scroll_top = Some(pinned.saturating_sub(lines));
        }
        let next = self.chat_scroll_from_bottom.saturating_add(lines);
        if self.chat_max_scroll > 0 && self.chat_pinned_scroll_top.is_none() {
            self.chat_scroll_from_bottom = next.min(self.chat_max_scroll);
        } else {
            self.chat_scroll_from_bottom = next;
        }
    }

    fn scroll_chat_down(&mut self, lines: u16) {
        if let Some(pinned) = self.chat_pinned_scroll_top {
            self.chat_pinned_scroll_top = Some(pinned.saturating_add(lines));
        }
        self.chat_scroll_from_bottom = self.chat_scroll_from_bottom.saturating_sub(lines);
        if self.chat_scroll_from_bottom == 0 && self.chat_pinned_scroll_top.is_none() {
            self.chat_new_below = false;
        }
    }

    fn chat_insert_char(&mut self, ch: char) {
        let byte_idx = char_to_byte_idx(&self.chat_input, self.chat_cursor);
        self.chat_input.insert(byte_idx, ch);
        self.chat_cursor += 1;
    }

    fn chat_backspace(&mut self) {
        if self.chat_cursor == 0 {
            return;
        }
        let prev_char = self.chat_cursor - 1;
        let start = char_to_byte_idx(&self.chat_input, prev_char);
        let end = char_to_byte_idx(&self.chat_input, self.chat_cursor);
        self.chat_input.replace_range(start..end, "");
        self.chat_cursor = prev_char;
    }

    fn chat_delete(&mut self) {
        let len = self.chat_input.chars().count();
        if self.chat_cursor >= len {
            return;
        }
        let start = char_to_byte_idx(&self.chat_input, self.chat_cursor);
        let end = char_to_byte_idx(&self.chat_input, self.chat_cursor + 1);
        self.chat_input.replace_range(start..end, "");
    }

    fn attach_selected_item_to_chat(&mut self, snapshot: &AppSnapshot) {
        let summary = match self.resolve_detail_target(snapshot) {
            Some(DetailTarget::Queue(item)) => format_queue_context(item),
            Some(DetailTarget::Endpoint { kind, record }) => {
                let short_kind = if kind.starts_with("Origin") {
                    "Origin"
                } else {
                    "Destination"
                };
                format_endpoint_context(short_kind, record)
            }
            Some(DetailTarget::Error(err)) => format_error_context(err),
            Some(DetailTarget::Stream(ev)) => format_stream_context(ev),
            None => {
                self.set_toast("No selected item to attach to AI Chat");
                return;
            }
        };

        self.chat_focused_context = Some(summary);
        self.switch_tab(ActiveTab::AiChat);
        self.set_toast("Attached selected item to AI Chat");
    }

    // -----------------------------------------------------------------------
    // Portable Settings Helpers (Tab [8])
    // -----------------------------------------------------------------------

    fn selected_setting_field(&self) -> settings::SettingField {
        let idx = self
            .settings_selected
            .min(settings::SETTING_FIELDS.len() - 1);
        settings::SETTING_FIELDS[idx]
    }

    fn run_settings_discovery(&mut self, notify: bool) {
        let disc = run_machine_discovery(
            self.settings_draft.llama_server_path.as_deref(),
            self.settings_draft.model_path.as_deref(),
        );
        let summary = format!(
            "Auto-Detect: {} llama-server, {} .gguf, {} HF cached, {} NICs",
            disc.llama_servers.len(),
            disc.local_ggufs.len(),
            disc.cached_hf_models.len(),
            disc.active_adapters.len(),
        );
        self.settings_discovery = disc;
        self.settings_discovery_done = true;
        if notify {
            self.set_toast(summary);
        }
    }

    fn activate_selected_setting(&mut self) {
        let field = self.selected_setting_field();
        if field.is_direct_toggle() {
            if let Some(msg) =
                field.step_value(1, &mut self.settings_draft, &self.settings_discovery)
            {
                self.set_toast(msg);
            }
        } else {
            self.begin_settings_edit_if_applicable();
        }
    }

    fn begin_settings_edit_if_applicable(&mut self) {
        let field = self.selected_setting_field();
        if field.is_direct_toggle() {
            return;
        }
        let initial = field.edit_initial_value(&self.settings_draft);
        self.settings_edit_cursor = initial.chars().count();
        self.settings_edit_buf = initial;
        self.settings_editing = true;
    }

    fn cancel_settings_edit(&mut self) {
        self.settings_editing = false;
        self.settings_edit_buf.clear();
        self.settings_edit_cursor = 0;
    }

    fn commit_settings_edit(&mut self) {
        let field = self.selected_setting_field();
        let raw = self.settings_edit_buf.clone();
        match field.commit_edit(&raw, &mut self.settings_draft) {
            Ok(opt_msg) => {
                self.cancel_settings_edit();
                if let Some(msg) = opt_msg {
                    self.set_toast(msg);
                }
            }
            Err(err) => {
                self.set_toast(err);
            }
        }
    }

    fn step_selected_setting(&mut self, delta: isize) {
        let field = self.selected_setting_field();
        if let Some(msg) =
            field.step_value(delta, &mut self.settings_draft, &self.settings_discovery)
        {
            self.set_toast(msg);
        }
    }

    fn settings_edit_insert_char(&mut self, ch: char) {
        let byte_idx = char_to_byte_idx(&self.settings_edit_buf, self.settings_edit_cursor);
        self.settings_edit_buf.insert(byte_idx, ch);
        self.settings_edit_cursor += 1;
    }

    fn settings_edit_backspace(&mut self) {
        if self.settings_edit_cursor == 0 {
            return;
        }
        let prev_char = self.settings_edit_cursor - 1;
        let start = char_to_byte_idx(&self.settings_edit_buf, prev_char);
        let end = char_to_byte_idx(&self.settings_edit_buf, self.settings_edit_cursor);
        self.settings_edit_buf.replace_range(start..end, "");
        self.settings_edit_cursor = prev_char;
    }

    fn settings_edit_delete(&mut self) {
        let len = self.settings_edit_buf.chars().count();
        if self.settings_edit_cursor >= len {
            return;
        }
        let start = char_to_byte_idx(&self.settings_edit_buf, self.settings_edit_cursor);
        let end = char_to_byte_idx(&self.settings_edit_buf, self.settings_edit_cursor + 1);
        self.settings_edit_buf.replace_range(start..end, "");
    }

    fn dispatch_apply_settings(&mut self) -> UiCommand {
        let mut draft = self.settings_draft.clone();
        draft.sanitize();
        self.settings_draft = draft.clone();
        self.set_toast("Saving & applying portable settings...");
        UiCommand::ApplySettings(draft)
    }

    fn reset_settings_to_defaults(&mut self) {
        self.settings_draft = PortableSettings::default();
        self.set_toast("Reset draft to defaults (press Ctrl+S to save & apply)");
    }

    fn revert_settings_draft(&mut self) {
        if self.settings_is_dirty() {
            self.settings_draft = self.settings_saved.clone();
            self.set_toast("Reverted unsaved settings changes");
        } else {
            self.set_toast("No unsaved changes to revert");
        }
    }

    fn dispatch_relaunch_admin(&mut self) -> UiCommand {
        if self.settings_is_admin {
            self.set_toast("Already running as Administrator");
            return UiCommand::None;
        }
        let mut draft = self.settings_draft.clone();
        draft.sanitize();
        self.settings_draft = draft.clone();
        self.set_toast("Requesting Administrator UAC relaunch...");
        UiCommand::RelaunchAsAdmin(draft)
    }
}

fn is_fast_modifier(modifiers: KeyModifiers) -> bool {
    modifiers.contains(KeyModifiers::SHIFT) || modifiers.contains(KeyModifiers::CONTROL)
}

fn point_in_rect(col: u16, row: u16, rect: Rect) -> bool {
    rect.width > 0
        && rect.height > 0
        && col >= rect.x
        && col < rect.x.saturating_add(rect.width)
        && row >= rect.y
        && row < rect.y.saturating_add(rect.height)
}

fn char_to_byte_idx(s: &str, char_idx: usize) -> usize {
    s.char_indices()
        .nth(char_idx)
        .map(|(byte_idx, _)| byte_idx)
        .unwrap_or(s.len())
}

fn format_queue_context(item: &QueueItem) -> String {
    let host = item
        .hostname
        .as_deref()
        .filter(|h| !h.is_empty())
        .map(|h| format!(" ({})", h))
        .unwrap_or_default();
    let proc_detail = match &item.process {
        Some(p) => match p.exe_path.as_deref().filter(|s| !s.is_empty()) {
            Some(path) => format!("{} (PID {}, path={})", p.name, p.pid, path),
            None => format!("{} (PID {})", p.name, p.pid),
        },
        None => "unknown".to_string(),
    };
    let mut out = format!(
        "Queue #{} [{} risk={} heur={}] @{} {} {} {}:{} -> {}:{}{} scope={} vol={} ({} pkts) errs={} proc={}",
        item.id,
        item.verdict.label(),
        item.risk_score,
        item.heuristic_score,
        theme::format_local_hms(item.last_seen),
        item.direction,
        item.protocol,
        item.origin_ip,
        item.origin_port,
        item.destination_ip,
        item.destination_port,
        host,
        item.remote_scope,
        theme::format_bytes(item.bytes),
        item.packets,
        item.related_errors,
        proc_detail,
    );
    if let Some(ai) = &item.ai_assessment {
        out.push_str(&format!(" ai_cat=\"{}\"", ai.category));
    }
    if !item.heuristic_reasons.is_empty() {
        let reasons = item
            .heuristic_reasons
            .iter()
            .take(2)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ");
        out.push_str(&format!(" reasons=\"{}\"", reasons));
    }
    if let Some(note) = item.user_note.as_deref().filter(|n| !n.trim().is_empty()) {
        out.push_str(&format!(" note=\"{}\"", note));
    }
    out
}

fn format_endpoint_context(kind: &str, ep: &EndpointRecord) -> String {
    let host = if ep.hostnames.is_empty() {
        String::new()
    } else {
        let joined = ep
            .hostnames
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        format!(" ({})", joined)
    };
    let procs = if ep.processes.is_empty() {
        "unknown".to_string()
    } else {
        ep.processes.iter().take(4).cloned().collect::<Vec<_>>().join(", ")
    };
    let paths = if ep.process_paths.is_empty() {
        String::new()
    } else {
        let joined = ep
            .process_paths
            .iter()
            .take(2)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ");
        format!(" paths=[{}]", joined)
    };
    let ports = if ep.ports_seen.is_empty() {
        "-".to_string()
    } else {
        ep.ports_seen
            .iter()
            .take(8)
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut out = format!(
        "{} {}{} [{} risk={} scope={}] seen={}..{} rx={} ({}p) tx={} ({}p) flows={} errs={} ports=[{}] procs={}{}",
        kind,
        ep.ip,
        host,
        ep.verdict.label(),
        ep.risk_score,
        ep.scope,
        theme::format_local_hms(ep.first_seen),
        theme::format_local_hms(ep.last_seen),
        theme::format_bytes(ep.bytes_in),
        ep.packets_in,
        theme::format_bytes(ep.bytes_out),
        ep.packets_out,
        ep.flow_count,
        ep.error_count,
        ports,
        procs,
        paths,
    );
    if let Some(cat) = ep.ai_category.as_deref().filter(|c| !c.is_empty()) {
        out.push_str(&format!(" ai_cat=\"{}\"", cat));
    }
    out
}

fn format_error_context(err: &NetworkError) -> String {
    let src = match (err.src_ip, err.src_port) {
        (Some(ip), Some(p)) => format!("{}:{}", ip, p),
        (Some(ip), None) => ip.to_string(),
        _ => "local".to_string(),
    };
    let dst = match (err.dst_ip, err.dst_port) {
        (Some(ip), Some(p)) => format!("{}:{}", ip, p),
        (Some(ip), None) => ip.to_string(),
        _ => "-".to_string(),
    };
    let domain = err
        .domain
        .as_deref()
        .filter(|d| !d.is_empty())
        .map(|d| format!(" ({})", d))
        .unwrap_or_default();
    let proc_detail = match &err.process {
        Some(p) => match p.exe_path.as_deref().filter(|s| !s.is_empty()) {
            Some(path) => format!("{} (PID {}, path={})", p.name, p.pid, path),
            None => format!("{} (PID {})", p.name, p.pid),
        },
        None => "unknown".to_string(),
    };
    format!(
        "Error #{} [{} {}] @{} {} -> {}{} proc={} detail=\"{}\"",
        err.id,
        err.severity,
        err.kind,
        theme::format_local_hms(err.timestamp),
        src,
        dst,
        domain,
        proc_detail,
        theme::truncate(&err.detail, 120),
    )
}

fn format_stream_context(ev: &TrafficEvent) -> String {
    let host = ev
        .hostname
        .as_deref()
        .filter(|h| !h.is_empty())
        .map(|h| format!(" ({})", h))
        .unwrap_or_default();
    let proc_detail = match &ev.process {
        Some(p) => match p.exe_path.as_deref().filter(|s| !s.is_empty()) {
            Some(path) => format!("{} (PID {}, path={})", p.name, p.pid, path),
            None => format!("{} (PID {})", p.name, p.pid),
        },
        None => "unknown".to_string(),
    };
    let flags_state = match (ev.tcp_flags.as_deref(), ev.tcp_state.as_deref()) {
        (Some(f), Some(s)) => format!("flags={} state={}", f, s),
        (Some(f), None) => format!("flags={}", f),
        (None, Some(s)) => format!("state={}", s),
        (None, None) => "state=-".to_string(),
    };
    let mut out = format!(
        "Stream #{} @{} {} {} {}:{} -> {}:{}{} vol={} ({} pkts) {} proc={}",
        ev.id,
        theme::format_local_hms(ev.timestamp),
        ev.direction,
        ev.protocol,
        ev.src_ip,
        ev.src_port,
        ev.dst_ip,
        ev.dst_port,
        host,
        theme::format_bytes(ev.bytes),
        ev.packets,
        flags_state,
        proc_detail,
    );
    if let Some(iface) = ev.interface_name.as_deref().filter(|i| !i.is_empty()) {
        out.push_str(&format!(" iface={}", iface));
    }
    if let Some(note) = ev.note.as_deref().filter(|n| !n.trim().is_empty()) {
        out.push_str(&format!(" note=\"{}\"", note));
    }
    out
}

#[derive(Clone, Copy)]
enum QueueActionKind {
    Verify,
    Flag,
    Dismiss,
    Revert,
    Reassess,
}

#[derive(Clone, Copy)]
enum EndpointActionKind {
    ToggleVerify,
    ToggleFlag,
    Revert,
}

fn format_table_lock_pill(new_items: usize) -> String {
    if new_items > 0 {
        format!(" SCROLL LOCKED (+{} new) [g/↑: Live] ", new_items)
    } else {
        " SCROLL LOCKED [g/↑: Live] ".to_string()
    }
}

fn count_new_queue_items(
    live: &[QueueItem],
    frozen: &[QueueItem],
    removed_ids: &[u64],
) -> usize {
    let mut seen: HashSet<u64> = HashSet::with_capacity(frozen.len() + removed_ids.len());
    for item in frozen {
        seen.insert(item.id);
    }
    for &id in removed_ids {
        seen.insert(id);
    }
    live.iter().filter(|item| !seen.contains(&item.id)).count()
}

fn count_new_endpoints(live: &[EndpointRecord], frozen: &[EndpointRecord]) -> usize {
    let seen: HashSet<IpAddr> = frozen.iter().map(|ep| ep.ip).collect();
    live.iter()
        .filter(|ep| !seen.contains(&ep.ip))
        .count()
        .max(live.len().saturating_sub(frozen.len()))
}

fn count_new_errors(live: &[NetworkError], frozen: &[NetworkError]) -> usize {
    let seen: HashSet<u64> = frozen.iter().map(|err| err.id).collect();
    live.iter()
        .filter(|err| !seen.contains(&err.id))
        .count()
        .max(live.len().saturating_sub(frozen.len()))
}

fn count_new_stream_events(live: &[TrafficEvent], frozen: &[TrafficEvent]) -> usize {
    let seen: HashSet<u64> = frozen.iter().map(|ev| ev.id).collect();
    live.iter()
        .filter(|ev| !seen.contains(&ev.id))
        .count()
        .max(live.len().saturating_sub(frozen.len()))
}

fn active_queue_count(snapshot: &AppSnapshot) -> usize {
    snapshot
        .queue
        .iter()
        .filter(|q| {
            matches!(
                q.verdict,
                TrustVerdict::Threat
                    | TrustVerdict::Suspicious
                    | TrustVerdict::Unverified
                    | TrustVerdict::PendingAi
            )
        })
        .count()
}

// ---------------------------------------------------------------------------
// Headless Render Verification & Interaction Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use std::collections::{BTreeSet, HashMap};
    use std::net::{IpAddr, Ipv4Addr};

    use crate::types::{
        ActivityEntry, AiAssessment, AiStatus, AiVerdictLabel, CaptureMode, Direction,
        EndpointRecord, ErrorKind, ExportEndpointSort, ExportQueueFilter, ExportQueueSort,
        InterfaceMetrics, IpScope, NetworkError, ProcessInfo, Protocol, QueueItem, QueueKey,
        Severity, VerdictCounts,
    };

    fn mock_snapshot() -> AppSnapshot {
        let now = Utc::now();
        let local_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42));
        let threat_ip = IpAddr::V4(Ipv4Addr::new(185, 220, 101, 14));
        let susp_ip = IpAddr::V4(Ipv4Addr::new(45, 133, 1, 77));
        let unver_ip = IpAddr::V4(Ipv4Addr::new(34, 117, 59, 81));
        let ok_ip = IpAddr::V4(Ipv4Addr::new(140, 82, 112, 4));

        let mut protocol_counts = HashMap::new();
        protocol_counts.insert(Protocol::Tls, 420);
        protocol_counts.insert(Protocol::Tcp, 195);
        protocol_counts.insert(Protocol::Udp, 140);
        protocol_counts.insert(Protocol::Dns, 88);
        protocol_counts.insert(Protocol::Http, 32);
        protocol_counts.insert(Protocol::Icmp, 14);

        let mut error_counts_by_kind = HashMap::new();
        error_counts_by_kind.insert(ErrorKind::TcpReset, 7);
        error_counts_by_kind.insert(ErrorKind::DnsNxdomain, 4);
        error_counts_by_kind.insert(ErrorKind::PortScanDetected, 2);
        error_counts_by_kind.insert(ErrorKind::HttpServerError, 1);

        let queue = vec![
            QueueItem {
                id: 1,
                key: QueueKey {
                    remote_ip: threat_ip,
                    remote_port: 4444,
                    protocol: Protocol::Tcp,
                    direction: Direction::Outbound,
                    process_name: "powershell.exe".to_string(),
                },
                origin_ip: local_ip,
                origin_port: 51234,
                destination_ip: threat_ip,
                destination_port: 4444,
                direction: Direction::Outbound,
                protocol: Protocol::Tcp,
                hostname: Some("c2-relay.darknet.invalid".to_string()),
                remote_scope: IpScope::Public,
                process: Some(ProcessInfo {
                    pid: 4820,
                    name: "powershell.exe".to_string(),
                    exe_path: Some("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe".to_string()),
                }),
                first_seen: now,
                last_seen: now,
                packets: 64,
                bytes: 48_120,
                related_errors: 3,
                heuristic_score: 88,
                heuristic_reasons: vec![
                    "Outbound connection to uncommon high-risk port 4444".to_string(),
                    "Script host powershell.exe contacting unverified public IP".to_string(),
                    "Repeated TCP RST spikes preceding established session".to_string(),
                ],
                verdict: TrustVerdict::Threat,
                risk_score: 92,
                ai_assessment: Some(AiAssessment {
                    verdict: AiVerdictLabel::Threat,
                    risk_score: 92,
                    category: "Possible C2 Beacon".to_string(),
                    summary: "PowerShell initiated an outbound TCP session to port 4444 on an unverified public host with error anomalies.".to_string(),
                    recommended_action: "Isolate process PID 4820 and block 185.220.101.14 immediately.".to_string(),
                    latency_ms: 42,
                    assessed_at: now,
                    model_name: "Qwen2.5-1.5B-Instruct (Q4_K_M)".to_string(),
                }),
                user_note: None,
                prior_verdict: None,
                prior_risk_score: None,
                user_flagged: false,
                user_verified: false,
            },
            QueueItem {
                id: 2,
                key: QueueKey {
                    remote_ip: susp_ip,
                    remote_port: 8443,
                    protocol: Protocol::Tls,
                    direction: Direction::Inbound,
                    process_name: "svchost.exe".to_string(),
                },
                origin_ip: susp_ip,
                origin_port: 59011,
                destination_ip: local_ip,
                destination_port: 8443,
                direction: Direction::Inbound,
                protocol: Protocol::Tls,
                hostname: None,
                remote_scope: IpScope::Public,
                process: Some(ProcessInfo {
                    pid: 1204,
                    name: "svchost.exe".to_string(),
                    exe_path: Some("C:\\Windows\\System32\\svchost.exe".to_string()),
                }),
                first_seen: now,
                last_seen: now,
                packets: 19,
                bytes: 9_800,
                related_errors: 1,
                heuristic_score: 61,
                heuristic_reasons: vec!["Unsolicited inbound public flow without reverse DNS".to_string()],
                verdict: TrustVerdict::Suspicious,
                risk_score: 64,
                ai_assessment: None,
                user_note: None,
                prior_verdict: None,
                prior_risk_score: None,
                user_flagged: false,
                user_verified: false,
            },
            QueueItem {
                id: 3,
                key: QueueKey {
                    remote_ip: unver_ip,
                    remote_port: 443,
                    protocol: Protocol::Tls,
                    direction: Direction::Outbound,
                    process_name: "curl.exe".to_string(),
                },
                origin_ip: local_ip,
                origin_port: 54002,
                destination_ip: unver_ip,
                destination_port: 443,
                direction: Direction::Outbound,
                protocol: Protocol::Tls,
                hostname: Some("telemetry-edge.example.net".to_string()),
                remote_scope: IpScope::Public,
                process: Some(ProcessInfo {
                    pid: 7740,
                    name: "curl.exe".to_string(),
                    exe_path: Some("C:\\Windows\\System32\\curl.exe".to_string()),
                }),
                first_seen: now,
                last_seen: now,
                packets: 12,
                bytes: 4_300,
                related_errors: 0,
                heuristic_score: 30,
                heuristic_reasons: vec!["First-time public destination".to_string()],
                verdict: TrustVerdict::PendingAi,
                risk_score: 30,
                ai_assessment: None,
                user_note: None,
                prior_verdict: None,
                prior_risk_score: None,
                user_flagged: false,
                user_verified: false,
            },
        ];

        let origins = vec![
            EndpointRecord {
                ip: local_ip,
                scope: IpScope::PrivateLan,
                hostnames: BTreeSet::from(["WORKSTATION-01.lan".to_string()]),
                ports_seen: BTreeSet::from([51234, 54002, 8443]),
                protocols: BTreeSet::from([Protocol::Tls, Protocol::Tcp, Protocol::Dns]),
                processes: BTreeSet::from(["powershell.exe".to_string(), "chrome.exe".to_string()]),
                process_paths: BTreeSet::from(["C:\\Program Files\\Google\\Chrome\\chrome.exe".to_string()]),
                first_seen: now,
                last_seen: now,
                packets_in: 1_200,
                packets_out: 950,
                bytes_in: 2_450_000,
                bytes_out: 680_000,
                flow_count: 18,
                error_count: 2,
                verdict: TrustVerdict::VerifiedBenign,
                risk_score: 8,
                ai_category: Some("Local Workstation".to_string()),
                ai_summary: Some("Primary host adapter generating expected outbound sessions.".to_string()),
                user_verified: true,
            },
            EndpointRecord {
                ip: susp_ip,
                scope: IpScope::Public,
                hostnames: BTreeSet::new(),
                ports_seen: BTreeSet::from([8443, 443, 22]),
                protocols: BTreeSet::from([Protocol::Tcp, Protocol::Tls]),
                processes: BTreeSet::from(["svchost.exe".to_string()]),
                process_paths: BTreeSet::new(),
                first_seen: now,
                last_seen: now,
                packets_in: 45,
                packets_out: 12,
                bytes_in: 19_200,
                bytes_out: 4_100,
                flow_count: 4,
                error_count: 2,
                verdict: TrustVerdict::Suspicious,
                risk_score: 64,
                ai_category: Some("External Scanner".to_string()),
                ai_summary: Some("Probed multiple local service ports.".to_string()),
                user_verified: false,
            },
        ];

        let destinations = vec![
            EndpointRecord {
                ip: threat_ip,
                scope: IpScope::Public,
                hostnames: BTreeSet::from(["c2-relay.darknet.invalid".to_string()]),
                ports_seen: BTreeSet::from([4444]),
                protocols: BTreeSet::from([Protocol::Tcp]),
                processes: BTreeSet::from(["powershell.exe".to_string()]),
                process_paths: BTreeSet::from([
                    "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe".to_string(),
                ]),
                first_seen: now,
                last_seen: now,
                packets_in: 30,
                packets_out: 34,
                bytes_in: 22_000,
                bytes_out: 26_120,
                flow_count: 2,
                error_count: 3,
                verdict: TrustVerdict::Threat,
                risk_score: 92,
                ai_category: Some("Possible C2 Beacon".to_string()),
                ai_summary: Some("Flagged by autonomous AI due to port 4444 PowerShell session.".to_string()),
                user_verified: false,
            },
            EndpointRecord {
                ip: ok_ip,
                scope: IpScope::Public,
                hostnames: BTreeSet::from(["api.github.com".to_string()]),
                ports_seen: BTreeSet::from([443]),
                protocols: BTreeSet::from([Protocol::Tls]),
                processes: BTreeSet::from(["git.exe".to_string()]),
                process_paths: BTreeSet::from(["C:\\Program Files\\Git\\cmd\\git.exe".to_string()]),
                first_seen: now,
                last_seen: now,
                packets_in: 540,
                packets_out: 310,
                bytes_in: 1_850_000,
                bytes_out: 192_000,
                flow_count: 7,
                error_count: 0,
                verdict: TrustVerdict::VerifiedBenign,
                risk_score: 5,
                ai_category: Some("Developer VCS".to_string()),
                ai_summary: Some("Verified GitHub API HTTPS traffic.".to_string()),
                user_verified: true,
            },
        ];

        let errors = vec![
            NetworkError {
                id: 101,
                timestamp: now,
                severity: Severity::Critical,
                kind: ErrorKind::PortScanDetected,
                src_ip: Some(susp_ip),
                src_port: Some(59011),
                dst_ip: Some(local_ip),
                dst_port: Some(22),
                domain: None,
                process: None,
                detail: "Rapid SYN fan-out across 14 ports in 3s".to_string(),
            },
            NetworkError {
                id: 102,
                timestamp: now,
                severity: Severity::High,
                kind: ErrorKind::TcpReset,
                src_ip: Some(threat_ip),
                src_port: Some(4444),
                dst_ip: Some(local_ip),
                dst_port: Some(51234),
                domain: Some("c2-relay.darknet.invalid".to_string()),
                process: Some(ProcessInfo {
                    pid: 4820,
                    name: "powershell.exe".to_string(),
                    exe_path: None,
                }),
                detail: "Abrupt TCP RST received from remote host".to_string(),
            },
            NetworkError {
                id: 103,
                timestamp: now,
                severity: Severity::Medium,
                kind: ErrorKind::DnsNxdomain,
                src_ip: Some(local_ip),
                src_port: Some(53120),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
                dst_port: Some(53),
                domain: Some("nonexistent-dga-8392.invalid".to_string()),
                process: Some(ProcessInfo {
                    pid: 4820,
                    name: "powershell.exe".to_string(),
                    exe_path: None,
                }),
                detail: "NXDOMAIN response for suspicious high-entropy query".to_string(),
            },
        ];

        let live_stream = vec![
            TrafficEvent {
                id: 9001,
                timestamp: now,
                direction: Direction::Outbound,
                protocol: Protocol::Tls,
                src_ip: local_ip,
                src_port: 55110,
                dst_ip: ok_ip,
                dst_port: 443,
                bytes: 14_200,
                packets: 12,
                tcp_flags: Some("PA".to_string()),
                tcp_state: Some("ESTABLISHED".to_string()),
                hostname: Some("api.github.com".to_string()),
                process: Some(ProcessInfo {
                    pid: 3321,
                    name: "git.exe".to_string(),
                    exe_path: Some("C:\\Program Files\\Git\\cmd\\git.exe".to_string()),
                }),
                interface_name: Some("Ethernet0".to_string()),
                note: Some("TLS 1.3 SNI verified".to_string()),
            },
            TrafficEvent {
                id: 9002,
                timestamp: now,
                direction: Direction::Outbound,
                protocol: Protocol::Tcp,
                src_ip: local_ip,
                src_port: 51234,
                dst_ip: threat_ip,
                dst_port: 4444,
                bytes: 2_048,
                packets: 4,
                tcp_flags: Some("S".to_string()),
                tcp_state: Some("SYN_SENT".to_string()),
                hostname: Some("c2-relay.darknet.invalid".to_string()),
                process: Some(ProcessInfo {
                    pid: 4820,
                    name: "powershell.exe".to_string(),
                    exe_path: None,
                }),
                interface_name: Some("Ethernet0".to_string()),
                note: Some("Flagged by heuristics".to_string()),
            },
        ];

        let activity_log = vec![
            ActivityEntry {
                timestamp: now,
                severity: Severity::Critical,
                source: "AI-TRIAGE".to_string(),
                message: "Marked #1 185.220.101.14:4444 as THREAT (risk 92, 42ms)".to_string(),
            },
            ActivityEntry {
                timestamp: now,
                severity: Severity::Info,
                source: "CAPTURE".to_string(),
                message: "Elevated SIO_RCVALL raw packet + IP Helper mode active".to_string(),
            },
        ];

        let rx_history_kbps: Vec<u64> = (0..60).map(|i| 40 + ((i * 19) % 260)).collect();
        let tx_history_kbps: Vec<u64> = (0..60).map(|i| 15 + ((i * 11) % 120)).collect();

        AppSnapshot {
            started_at: now,
            capture_mode: CaptureMode::RawPacketAndProcess,
            capture_mode_reason: "Admin raw socket capture active".to_string(),
            is_admin: true,
            local_ips: vec![local_ip],
            interfaces: vec![InterfaceMetrics {
                name: "Ethernet0".to_string(),
                local_ips: vec![local_ip],
                rx_bytes_per_sec: 145_000,
                tx_bytes_per_sec: 48_000,
                rx_packets_per_sec: 180,
                tx_packets_per_sec: 95,
                in_errors: 0,
                out_errors: 0,
                in_discards: 0,
                out_discards: 0,
            }],
            ai_status: AiStatus {
                state: AiEngineState::ReadyIdle,
                model_name: "Qwen2.5-1.5B-Instruct (Q4_K_M)".to_string(),
                backend_label: "llama-server Vulkan".to_string(),
                endpoint_url: "http://127.0.0.1:11435".to_string(),
                total_assessments: 12,
                avg_latency_ms: 42,
                pending_requests: 1,
                last_error: None,
                status_detail: None,
                model_cache_dir: None,
            },
            mcp_status: crate::types::McpStatus {
                state: McpServerState::Listening,
                endpoint_url: "http://127.0.0.1:11436/mcp".to_string(),
                sse_url: "http://127.0.0.1:11436/sse".to_string(),
                allow_triage_actions: true,
                auth_required: false,
                total_requests: 3,
                active_sse_clients: 0,
                last_error: None,
            },
            total_packets_in: 14_820,
            total_packets_out: 9_340,
            total_bytes_in: 18_400_000,
            total_bytes_out: 4_120_000,
            total_errors: 14,
            rx_history_kbps,
            tx_history_kbps,
            protocol_counts,
            error_counts_by_kind,
            queue,
            origins,
            destinations,
            errors,
            live_stream,
            activity_log,
            verdict_counts: VerdictCounts {
                verified: 14,
                pending_ai: 1,
                unverified: 2,
                suspicious: 1,
                threat: 1,
                dismissed: 0,
            },
            dns_cache: HashMap::new(),
            system_dns_servers: Vec::new(),
            allowlisted_ips: Vec::new(),
            allowlisted_pairs: Vec::new(),
            flagged_threat_ips: Vec::new(),
        }
    }

    fn render_to_buffer(
        ui: &mut UiState,
        snapshot: &AppSnapshot,
        width: u16,
        height: u16,
    ) -> ratatui::buffer::Buffer {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).expect("create test terminal");
        terminal
            .draw(|f| ui.render(f, snapshot))
            .expect("render frame");
        terminal.backend().buffer().clone()
    }

    fn render_to_string(ui: &mut UiState, snapshot: &AppSnapshot, width: u16, height: u16) -> String {
        let buf = render_to_buffer(ui, snapshot, width, height);
        let mut out = String::new();
        for y in 0..height {
            for x in 0..width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn headless_render_all_tabs_and_modals_at_140x40_and_100x30() {
        let snapshot = mock_snapshot();

        for (w, h) in [(140u16, 40u16), (100u16, 30u16)] {
            let mut ui = UiState::new();
            ui.set_toast("Snapshot exported cleanly");

            // Tab 1: Dashboard
            ui.active_tab = ActiveTab::Dashboard;
            let s1 = render_to_string(&mut ui, &snapshot, w, h);
            assert!(s1.contains(" NETWATCH "), "missing brand at {w}x{h}");
            assert!(!s1.contains("NETWATCH // AI"), "legacy brand still present at {w}x{h}");
            assert!(s1.contains("RAW+PROC (Admin)"), "missing mode pill at {w}x{h}");
            assert!(s1.contains("AI READY"), "missing AI pill at {w}x{h}");
            assert!(s1.contains("QUEUE: 3"), "missing queue alert pill at {w}x{h}");
            assert!(s1.contains("Traffic Volume (Session)"), "missing KPI 1 at {w}x{h}");
            assert!(s1.contains("Review Queue"), "missing KPI 2 at {w}x{h}");
            assert!(s1.contains("Error Telemetry"), "missing KPI 3 at {w}x{h}");
            assert!(s1.contains("Autonomous AI"), "missing KPI 4 at {w}x{h}");
            assert!(s1.contains("Throughput Sparklines (Last 60s)"), "missing sparklines at {w}x{h}");
            assert!(s1.contains("Protocol Mix"), "missing protocol mix at {w}x{h}");
            assert!(s1.contains("Trust Posture"), "missing trust posture at {w}x{h}");

            // Tab 2: Threat Queue
            ui.active_tab = ActiveTab::ThreatQueue;
            let s2 = render_to_string(&mut ui, &snapshot, w, h);
            assert!(s2.contains("Threat & Verification Queue"), "missing queue table at {w}x{h}");
            assert!(s2.contains("Live Triage Inspector"), "missing inspector at {w}x{h}");
            assert!(s2.contains("powershell.exe"), "missing queue process at {w}x{h}");
            assert!(s2.contains("Possible C2 Beacon"), "missing AI category at {w}x{h}");

            // Tab 3: Origins
            ui.active_tab = ActiveTab::Origins;
            let s3 = render_to_string(&mut ui, &snapshot, w, h);
            assert!(s3.contains("Origins Catalog"), "missing origins title at {w}x{h}");
            assert!(s3.contains("Endpoint Inspector"), "missing endpoint inspector at {w}x{h}");
            assert!(s3.contains("192.168.1.42"), "missing origin IP at {w}x{h}");

            // Tab 4: Destinations
            ui.active_tab = ActiveTab::Destinations;
            let s4 = render_to_string(&mut ui, &snapshot, w, h);
            assert!(s4.contains("Destinations Catalog"), "missing destinations title at {w}x{h}");
            assert!(s4.contains("185.220.101.14"), "missing threat dest IP at {w}x{h}");

            // Tab 5: Errors
            ui.active_tab = ActiveTab::Errors;
            let s5 = render_to_string(&mut ui, &snapshot, w, h);
            assert!(s5.contains("Error Category Summary"), "missing error summary at {w}x{h}");
            assert!(s5.contains("Network Errors Catalog"), "missing error table at {w}x{h}");
            assert!(s5.contains("TCP RST"), "missing TCP RST pill at {w}x{h}");
            assert!(s5.contains("DNS NXDOMAIN"), "missing DNS NXDOMAIN pill at {w}x{h}");

            // Tab 6: Live Stream
            ui.active_tab = ActiveTab::LiveStream;
            let s6 = render_to_string(&mut ui, &snapshot, w, h);
            assert!(s6.contains("Live Packet & Flow Stream"), "missing stream title at {w}x{h}");
            assert!(s6.contains("LIVE"), "missing LIVE status at {w}x{h}");
            assert!(s6.contains("api.github.com"), "missing stream hostname at {w}x{h}");

            // Tab 7: AI Chat (Empty state + Quick Prompts + Live Context Sidebar)
            ui.switch_tab(ActiveTab::AiChat);
            let s7 = render_to_string(&mut ui, &snapshot, w, h);
            assert!(s7.contains("[7] AI Chat"), "missing AI Chat tab label at {w}x{h}");
            assert!(s7.contains("NetWatch Analyst Chat"), "missing chat panel title at {w}x{h}");
            assert!(s7.contains("Ask NetWatch"), "missing chat input title at {w}x{h}");
            assert!(!s7.contains("NetWatch AI Analyst Chat"), "legacy chat title at {w}x{h}");
            assert!(s7.contains("[F1]"), "missing F1 quick prompt at {w}x{h}");
            assert!(s7.contains("[F2]"), "missing F2 quick prompt at {w}x{h}");
            assert!(s7.contains("[F3]"), "missing F3 quick prompt at {w}x{h}");
            assert!(s7.contains("[F4]"), "missing F4 quick prompt at {w}x{h}");
            assert!(s7.contains("Live Context Sent"), "missing context sidebar at {w}x{h}");
            assert!(s7.contains("INSERT"), "missing INSERT mode indicator at {w}x{h}");

            // Detail Modal on Threat Queue
            ui.switch_tab(ActiveTab::ThreatQueue);
            ui.show_detail_modal = true;
            let sd = render_to_string(&mut ui, &snapshot, w, h);
            assert!(sd.contains("Full Telemetry & AI Triage"), "missing detail modal at {w}x{h}");
            assert!(sd.contains("Heuristic Signals"), "missing heuristics in modal at {w}x{h}");
            ui.show_detail_modal = false;

            // Help Modal (includes AI Chat & [m] shortcut docs)
            ui.show_help_modal = true;
            let sh = render_to_string(&mut ui, &snapshot, w, h);
            assert!(sh.contains("NetWatch — Keyboard & Mouse Cheatsheet"), "missing help modal at {w}x{h}");
            assert!(!sh.contains("NetWatch AI — Keyboard"), "legacy help title at {w}x{h}");
            assert!(sh.contains("[7] AI Chat"), "missing AI Chat doc in help modal at {w}x{h}");
            assert!(sh.contains("F1 - F4"), "missing F1-F4 doc in help modal at {w}x{h}");
            assert!(sh.contains("Ctrl+L"), "missing Ctrl+L doc in help modal at {w}x{h}");
            ui.show_help_modal = false;

            // Search Overlay
            ui.search_active = true;
            ui.search_query = "powershell".to_string();
            let ss = render_to_string(&mut ui, &snapshot, w, h);
            assert!(ss.contains("Live Filter"), "missing search overlay at {w}x{h}");
            assert!(ss.contains("powershell"), "missing search query at {w}x{h}");
        }
    }

    #[test]
    fn key_and_mouse_interactions_work_as_specified() {
        let snapshot = mock_snapshot();
        let mut ui = UiState::new();

        // Render once to populate tab hitboxes
        let _ = render_to_string(&mut ui, &snapshot, 140, 40);
        assert_eq!(ui.tab_hitboxes.len(), 8);

        // Mouse click on Tab 2 hitbox switches to ThreatQueue
        let (tab2_rect, tab2) = ui.tab_hitboxes[1];
        assert_eq!(tab2, ActiveTab::ThreatQueue);
        ui.handle_mouse(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: tab2_rect.x + 1,
                row: tab2_rect.y,
                modifiers: KeyModifiers::NONE,
            },
            &snapshot,
        );
        assert_eq!(ui.active_tab, ActiveTab::ThreatQueue);

        // Verify action on selected top threat item (#1)
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(cmd, UiCommand::Action(UserAction::VerifyQueueItem(1))));

        // Navigate down with mouse wheel and flag #2
        ui.handle_mouse(
            MouseEvent {
                kind: MouseEventKind::ScrollDown,
                column: 10,
                row: 10,
                modifiers: KeyModifiers::NONE,
            },
            &snapshot,
        );
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(cmd, UiCommand::Action(UserAction::FlagThreatQueueItem(2))));

        // Search mode: typing 'q' MUST NOT quit!
        ui.handle_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE), &snapshot);
        assert!(ui.search_active);
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(cmd, UiCommand::None));
        assert_eq!(ui.search_query, "q");

        // Esc clears search and exits search mode
        ui.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), &snapshot);
        assert!(!ui.search_active);
        assert!(ui.search_query.is_empty());

        // Live stream pause & promote
        ui.handle_key(KeyEvent::new(KeyCode::Char('6'), KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.active_tab, ActiveTab::LiveStream);
        ui.handle_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE), &snapshot);
        assert!(ui.stream_paused);
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            cmd,
            UiCommand::Action(UserAction::PromoteStreamEventToQueue(9001))
        ));

        // 'q' outside search mode quits
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(cmd, UiCommand::Quit));
    }

    #[test]
    fn empty_snapshot_renders_without_panics() {
        let empty = AppSnapshot::default();
        let mut ui = UiState::new();
        for tab in ActiveTab::ALL {
            ui.active_tab = tab;
            let rendered = render_to_string(&mut ui, &empty, 100, 30);
            assert!(rendered.contains(" NETWATCH "));
        }
    }

    #[test]
    fn compact_terminals_and_all_detail_modals_render_cleanly() {
        let mut snapshot = mock_snapshot();
        let mut ui = UiState::new();

        // Exercise every tab's Detail Modal (including Dashboard -> top threat, Origins, Destinations, Errors, LiveStream)
        for tab in ActiveTab::ALL {
            ui.active_tab = tab;
            ui.show_detail_modal = true;
            let rendered = render_to_string(&mut ui, &snapshot, 100, 30);
            assert!(rendered.contains(" NETWATCH "));
            ui.show_detail_modal = false;
        }

        // Exercise alternate CaptureMode and AiEngineState pills
        snapshot.capture_mode = CaptureMode::ConnectionAndMib;
        snapshot.ai_status.state = AiEngineState::Assessing;
        let s_mib = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(s_mib.contains("CONN+MIB (User)"));
        assert!(s_mib.contains("ASSESSING..."));

        snapshot.capture_mode = CaptureMode::DemoSimulation;
        snapshot.ai_status.state = AiEngineState::Starting;
        let s_demo = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(s_demo.contains("DEMO SIM"));
        assert!(s_demo.contains("STARTING..."));

        // Very small terminal sizes must never panic
        for (w, h) in [(60, 20), (35, 10), (15, 5)] {
            for tab in ActiveTab::ALL {
                ui.active_tab = tab;
                let _ = render_to_string(&mut ui, &snapshot, w, h);
            }
        }
    }

    #[test]
    fn filter_sort_navigation_and_toast_lifecycle() {
        let snapshot = mock_snapshot();
        let mut ui = UiState::new();

        // Tab / BackTab cycling
        assert_eq!(ui.active_tab, ActiveTab::Dashboard);
        ui.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.active_tab, ActiveTab::ThreatQueue);
        ui.handle_key(KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT), &snapshot);
        assert_eq!(ui.active_tab, ActiveTab::Dashboard);

        // 't' cycles queue filter and jumps to ThreatQueue
        ui.handle_key(KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.active_tab, ActiveTab::ThreatQueue);
        assert_eq!(ui.queue_filter, QueueFilter::Threats);

        // 's' cycles queue sort
        ui.handle_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.queue_sort, QueueSort::Recent);

        // Dismiss, Reassess, ClearDismissed, Export actions
        let d_cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(d_cmd, UiCommand::Action(UserAction::DismissQueueItem(1))));
        let a_cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(a_cmd, UiCommand::Action(UserAction::ReassessQueueItem(1))));
        let c_cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(c_cmd, UiCommand::Action(UserAction::ClearDismissed)));
        let e_cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            e_cmd,
            UiCommand::Action(UserAction::ExportList(ExportListTarget::ThreatQueue {
                filter: ExportQueueFilter::Threats,
                sort: ExportQueueSort::Recent,
                ref search,
            })) if search.is_empty()
        ));

        // Release events are ignored (Windows crossterm safety)
        let mut rel = KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE);
        rel.kind = KeyEventKind::Release;
        let rel_cmd = ui.handle_key(rel, &snapshot);
        assert!(matches!(rel_cmd, UiCommand::None));

        // Ctrl+C quits even in search mode
        ui.search_active = true;
        let ctrl_c = ui.handle_key(
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
            &snapshot,
        );
        assert!(matches!(ctrl_c, UiCommand::Quit));

        // Toast expiration via tick() and animation frame advance
        let prev_frame = ui.anim_frame;
        ui.set_toast("Temporary notice");
        assert!(ui.toast.is_some());
        if let Some(t) = ui.toast.as_mut() {
            t.duration = Duration::ZERO;
        }
        ui.tick();
        assert!(ui.toast.is_none());
        assert_eq!(ui.anim_frame, prev_frame.wrapping_add(1));
    }

    #[test]
    fn ai_chat_send_thinking_response_and_unread_lifecycle() {
        let snapshot = mock_snapshot();
        let mut ui = UiState::new();

        // Press '7' to jump to Tab [7] AI Chat -> input box auto-focused!
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('7'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(cmd, UiCommand::None));
        assert_eq!(ui.active_tab, ActiveTab::AiChat);
        assert!(ui.chat_input_focused);

        // Render empty state at both 140x40 and 100x30 + narrow 84x28 (sidebar hidden)
        let s140 = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(s140.contains("Summarize top threats"));
        assert!(s140.contains("Priority Queue"));
        assert!(s140.contains("Top Errors"));

        let s100 = render_to_string(&mut ui, &snapshot, 100, 30);
        assert!(s100.contains("[F1]"));
        assert!(s100.contains("[F4]"));
        assert!(s100.contains("Live Context Sent"));

        let s_narrow = render_to_string(&mut ui, &snapshot, 84, 28);
        assert!(s_narrow.contains("NetWatch Analyst Chat"));
        assert!(!s_narrow.contains("Live Context Sent"));

        // Type a question containing global hotkey chars ('q', '1', 'v', 'd') + edit with Left/Backspace/Delete
        for ch in "quick 1vdz?".chars() {
            let c = ui.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE), &snapshot);
            assert!(matches!(c, UiCommand::None), "typing '{ch}' must not trigger global hotkey");
        }
        // Move left twice (before 'z'), delete 'z' -> "quick 1vd?"
        ui.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE), &snapshot);
        ui.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE), &snapshot);
        ui.handle_key(KeyEvent::new(KeyCode::Delete, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.chat_input, "quick 1vd?");

        // Press Enter -> emits UiCommand::SendChat and enters thinking state
        let send_cmd = ui.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE), &snapshot);
        match send_cmd {
            UiCommand::SendChat {
                request_id,
                prompt,
                history,
                focused_summary,
            } => {
                assert_eq!(request_id, 1);
                assert_eq!(prompt, "quick 1vd?");
                assert!(history.is_empty());
                assert!(focused_summary.is_none());
            }
            other => panic!("expected UiCommand::SendChat, got {:?}", other),
        }
        assert!(ui.chat_in_flight);
        assert!(ui.chat_input.is_empty());

        // Renders thinking banner & waiting hint
        ui.tick();
        let s_thinking = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(s_thinking.contains("> YOU"));
        assert!(s_thinking.contains("quick 1vd?"));
        assert!(s_thinking.contains("Analyzing live telemetry..."));
        assert!(s_thinking.contains("Waiting for response..."));
        assert!(s_thinking.contains("[7] AI Chat ●"));

        // Typing draft while in-flight works, but Enter blocks double-send!
        ui.handle_key(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE), &snapshot);
        ui.handle_key(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE), &snapshot);
        let blocked = ui.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE), &snapshot);
        assert!(matches!(blocked, UiCommand::None));
        assert_eq!(ui.chat_input, "ne");
        assert!(ui.chat_in_flight);

        // Deliver assistant response -> clears in_flight and renders reply + latency
        ui.on_chat_response(AiChatResponse {
            request_id: 1,
            reply: Ok(
                "Top active threat is Queue #1 (powershell.exe -> 185.220.101.14:4444, risk 92)."
                    .to_string(),
            ),
            latency_ms: 1320,
            model_name: "Qwen2.5-1.5B-Instruct (Q4_K_M)".to_string(),
            tools_used: Vec::new(),
        });
        assert!(!ui.chat_in_flight);
        assert!(!ui.chat_unread); // already on Tab 7

        let s_reply = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(s_reply.contains("* NETWATCH"));
        assert!(!s_reply.contains("NETWATCH AI"));
        assert!(s_reply.contains("(1.3s)"));
        assert!(s_reply.contains("185.220.101.14:4444"));
        assert!(!s_reply.contains("Analyzing live telemetry..."));

        // Next prompt carries prior history (User + Assistant) without duplicating new prompt
        let cmd2 = ui.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE), &snapshot);
        match cmd2 {
            UiCommand::SendChat {
                request_id,
                prompt,
                history,
                ..
            } => {
                assert_eq!(request_id, 2);
                assert_eq!(prompt, "ne");
                assert_eq!(history.len(), 2);
                assert_eq!(history[0].0, ChatRole::User);
                assert_eq!(history[1].0, ChatRole::Assistant);
            }
            other => panic!("expected second SendChat, got {:?}", other),
        }

        // Switch away with Tab -> exits focus, moves to Settings (and next Tab wraps to Dashboard);
        // reply arriving triggers unread & toast!
        ui.set_machine_discovery(MachineDiscovery::default());
        ui.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.active_tab, ActiveTab::Settings);
        assert!(!ui.chat_input_focused);
        ui.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.active_tab, ActiveTab::Dashboard);
        assert!(!ui.chat_input_focused);

        ui.on_chat_response(AiChatResponse {
            request_id: 2,
            reply: Err("Local AI server timed out".to_string()),
            latency_ms: 420,
            model_name: "Qwen2.5-1.5B".to_string(),
            tools_used: Vec::new(),
        });
        assert!(ui.chat_unread);
        assert_eq!(
            ui.toast.as_ref().map(|t| t.message.as_str()),
            Some("AI Chat replied — press [7] to view")
        );

        let s_dash_unread = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(s_dash_unread.contains("[7] AI Chat ●"));

        // Returning to Tab 7 clears unread and renders System error notice
        ui.handle_key(KeyEvent::new(KeyCode::Char('7'), KeyModifiers::NONE), &snapshot);
        assert!(!ui.chat_unread);
        assert!(ui.chat_input_focused);
        let s_err = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(s_err.contains("! SYSTEM"));
        assert!(s_err.contains("Local AI server timed out"));

        // Ctrl+L clears conversation history
        ui.handle_key(
            KeyEvent::new(KeyCode::Char('l'), KeyModifiers::CONTROL),
            &snapshot,
        );
        assert!(ui.chat_messages.is_empty());
        assert_eq!(
            ui.toast.as_ref().map(|t| t.message.as_str()),
            Some("Cleared AI chat conversation")
        );

        // Esc enters NAV mode so 'i' refocuses and 'q' quits
        ui.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), &snapshot);
        assert!(!ui.chat_input_focused);
        ui.handle_key(KeyEvent::new(KeyCode::Char('i'), KeyModifiers::NONE), &snapshot);
        assert!(ui.chat_input_focused);
        ui.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), &snapshot);
        let quit_cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(quit_cmd, UiCommand::Quit));
    }

    #[test]
    fn ask_ai_shortcut_attaches_focused_item_and_quick_prompts_work() {
        let snapshot = mock_snapshot();
        let mut ui = UiState::new();

        // Go to Threat Queue (Tab 2) and press 'm' to Ask AI about top Threat Queue item (#1)
        ui.handle_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.active_tab, ActiveTab::ThreatQueue);

        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(cmd, UiCommand::None));
        assert_eq!(ui.active_tab, ActiveTab::AiChat);
        assert!(ui.chat_input_focused);

        let ctx = ui
            .chat_focused_context
            .as_deref()
            .expect("focused context should be attached");
        assert!(ctx.contains("Queue #1"));
        assert!(ctx.contains("THREAT"));
        assert!(ctx.contains("185.220.101.14:4444"));
        assert!(ctx.contains("powershell.exe"));

        // Render and verify Focused Item chip appears in sidebar at both 140x40 and 100x30
        for (w, h) in [(140, 40), (100, 30)] {
            let rendered = render_to_string(&mut ui, &snapshot, w, h);
            assert!(rendered.contains("Focused Item"), "missing Focused Item card at {w}x{h}");
            assert!(rendered.contains("[Ctrl+X]"), "missing detach hint at {w}x{h}");
            assert!(rendered.contains("Queue #1"), "missing Queue #1 in focused card at {w}x{h}");
        }

        // Pressing F1 immediately dispatches quick prompt #1 WITH focused_summary attached
        let f1_cmd = ui.handle_key(KeyEvent::new(KeyCode::F(1), KeyModifiers::NONE), &snapshot);
        match f1_cmd {
            UiCommand::SendChat {
                prompt,
                focused_summary,
                ..
            } => {
                assert_eq!(prompt, chat::QUICK_PROMPTS[0].1);
                assert!(focused_summary.as_deref().unwrap_or("").contains("Queue #1"));
            }
            other => panic!("expected SendChat from F1, got {:?}", other),
        }

        // Ctrl+X detaches focused context chip
        ui.handle_key(
            KeyEvent::new(KeyCode::Char('x'), KeyModifiers::CONTROL),
            &snapshot,
        );
        assert!(ui.chat_focused_context.is_none());

        // Verify 'm' also works from Origins, Destinations, Errors, and Live Stream
        for (tab_key, expected_prefix) in [
            ('3', "Origin "),
            ('4', "Destination "),
            ('5', "Error #"),
            ('6', "Stream #"),
        ] {
            ui.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), &snapshot);
            ui.handle_key(KeyEvent::new(KeyCode::Char(tab_key), KeyModifiers::NONE), &snapshot);
            ui.handle_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE), &snapshot);
            assert_eq!(ui.active_tab, ActiveTab::AiChat);
            let attached = ui
                .chat_focused_context
                .as_deref()
                .expect("expected attached context");
            assert!(
                attached.starts_with(expected_prefix),
                "tab {tab_key} attached '{attached}', expected prefix '{expected_prefix}'"
            );
        }

        // Verify clicking a quick prompt hitbox in empty state submits it
        ui.chat_in_flight = false;
        ui.chat_messages.clear();
        let _ = render_to_string(&mut ui, &snapshot, 140, 40);
        assert_eq!(ui.chat_layout.quick_prompt_hitboxes.len(), 4);
        let (f2_rect, f2_idx) = ui.chat_layout.quick_prompt_hitboxes[1];
        assert_eq!(f2_idx, 1);
        let click_cmd = ui.handle_mouse(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: f2_rect.x + 2,
                row: f2_rect.y,
                modifiers: KeyModifiers::NONE,
            },
            &snapshot,
        );
        match click_cmd {
            UiCommand::SendChat { prompt, .. } => assert_eq!(prompt, chat::QUICK_PROMPTS[1].1),
            other => panic!("expected SendChat from mouse click on F2 prompt, got {:?}", other),
        }
    }

    #[test]
    fn ai_chat_scrolling_mouse_focus_and_utf8_editing() {
        let snapshot = mock_snapshot();
        let mut ui = UiState::new();
        ui.switch_tab(ActiveTab::AiChat);

        // Populate a long multi-turn conversation so vertical scrolling is active
        for i in 1..=10 {
            ui.chat_messages.push(ChatMessage {
                id: i * 2 - 1,
                timestamp: Utc::now(),
                role: ChatRole::User,
                content: format!("Question #{i}: inspect traffic to 185.220.101.14:4444"),
                latency_ms: None,
                model_name: None,
                tools_used: Vec::new(),
                attached_item: None,
            });
            ui.chat_messages.push(ChatMessage {
                id: i * 2,
                timestamp: Utc::now(),
                role: ChatRole::Assistant,
                content: format!(
                    "- Finding #{i}: powershell.exe connected to c2-relay.darknet.invalid:4444.\n- Recommendation: verify host and block suspicious egress immediately."
                ),
                latency_ms: Some(450 + i * 100),
                model_name: Some("Qwen2.5-1.5B".to_string()),
                tools_used: Vec::new(),
                attached_item: None,
            });
        }

        let bottom_frame = render_to_string(&mut ui, &snapshot, 100, 30);
        assert!(ui.chat_max_scroll > 0, "expected scrollable transcript");
        assert!(bottom_frame.contains("Finding #10"), "should auto-scroll to newest turn");
        assert!(!bottom_frame.contains("↑ SCROLLED"));

        // Scroll up while STILL in INSERT mode using PageUp / Up / mouse wheel
        ui.handle_key(KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE), &snapshot);
        assert!(ui.chat_scroll_from_bottom > 0);
        let scrolled_frame = render_to_string(&mut ui, &snapshot, 100, 30);
        assert!(scrolled_frame.contains("↑ SCROLLED"));

        ui.handle_mouse(
            MouseEvent {
                kind: MouseEventKind::ScrollUp,
                column: 20,
                row: 12,
                modifiers: KeyModifiers::NONE,
            },
            &snapshot,
        );
        let after_wheel_up = ui.chat_scroll_from_bottom;
        ui.handle_mouse(
            MouseEvent {
                kind: MouseEventKind::ScrollDown,
                column: 20,
                row: 12,
                modifiers: KeyModifiers::NONE,
            },
            &snapshot,
        );
        assert!(ui.chat_scroll_from_bottom < after_wheel_up);

        // While scrolled up, a new assistant reply MUST NOT yank the user to the bottom!
        ui.on_chat_response(AiChatResponse {
            request_id: 99,
            reply: Ok("Fresh reply at bottom".to_string()),
            latency_ms: 850,
            model_name: "Qwen2.5-1.5B".to_string(),
            tools_used: Vec::new(),
        });
        assert!(ui.chat_scroll_from_bottom > 0);
        assert!(ui.chat_new_below);
        let pinned_frame = render_to_string(&mut ui, &snapshot, 100, 30);
        assert!(pinned_frame.contains("↓ NEW MSG [G/End]"));

        // Exit to NAV mode, jump to bottom with 'G' -> clears chat_new_below and reveals reply,
        // then click inside input box to re-focus!
        ui.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), &snapshot);
        assert!(!ui.chat_input_focused);
        ui.handle_key(KeyEvent::new(KeyCode::Char('G'), KeyModifiers::SHIFT), &snapshot);
        assert_eq!(ui.chat_scroll_from_bottom, 0);
        assert!(!ui.chat_new_below);
        let snapped = render_to_string(&mut ui, &snapshot, 100, 30);
        assert!(snapped.contains("Fresh reply at bottom"));
        assert!(snapped.contains("(850ms)"));
        assert!(!snapped.contains("↓ NEW MSG [G/End]"));

        // Already at bottom (live): a subsequent reply stays pinned to the bottom automatically.
        ui.on_chat_response(AiChatResponse {
            request_id: 100,
            reply: Ok("Auto-scrolled live reply".to_string()),
            latency_ms: 420,
            model_name: "Qwen2.5-1.5B".to_string(),
            tools_used: Vec::new(),
        });
        assert_eq!(ui.chat_scroll_from_bottom, 0);
        assert!(!ui.chat_new_below);
        let live_bottom = render_to_string(&mut ui, &snapshot, 100, 30);
        assert!(live_bottom.contains("Auto-scrolled live reply"));

        let input_rect = ui.chat_layout.input_area;
        ui.handle_mouse(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: input_rect.x + 3,
                row: input_rect.y + 1,
                modifiers: KeyModifiers::NONE,
            },
            &snapshot,
        );
        assert!(ui.chat_input_focused);

        // UTF-8 safe editing (multi-byte arrows & accented chars + Home/End/Backspace)
        for ch in "café→ok".chars() {
            ui.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE), &snapshot);
        }
        assert_eq!(ui.chat_input, "café→ok");
        ui.handle_key(KeyEvent::new(KeyCode::Home, KeyModifiers::NONE), &snapshot);
        ui.handle_key(KeyEvent::new(KeyCode::Char('!'), KeyModifiers::NONE), &snapshot);
        ui.handle_key(KeyEvent::new(KeyCode::End, KeyModifiers::NONE), &snapshot);
        ui.handle_key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.chat_input, "!café→o");

        // Long overlong token wraps safely on UTF-8 boundaries
        let wrapped = chat::wrap_text("aaaaéééébbbbcccc", 5);
        assert_eq!(wrapped, vec!["aaaaé", "ééébb", "bbccc", "c"]);
    }

    #[test]
    fn ai_chat_tools_badge_capabilities_and_tab_bar_visibility() {
        let snapshot = mock_snapshot();
        let mut ui = UiState::new();
        ui.switch_tab(ActiveTab::AiChat);

        // Welcome screen & right sidebar show live tool capabilities, Errors count, and Stream count.
        for (w, h) in [(140u16, 40u16), (100u16, 30u16)] {
            let welcome = render_to_string(&mut ui, &snapshot, w, h);
            assert!(
                welcome.contains("Inspect all errors in the errors queue"),
                "missing updated F2 prompt at {w}x{h}"
            );
            assert!(
                welcome.contains("AI Capabilities"),
                "missing AI Capabilities card at {w}x{h}"
            );
            assert!(welcome.contains("Tools:"), "missing Tools strip at {w}x{h}");
            assert!(welcome.contains("IP Intel"), "missing IP Intel tool at {w}x{h}");
            assert!(welcome.contains("Web Search"), "missing Web Search tool at {w}x{h}");
            assert!(welcome.contains("Stream 2"), "missing live stream count at {w}x{h}");
            assert!(
                welcome.contains("Errors 3") || welcome.contains("Err 3"),
                "missing live errors count in KPI block at {w}x{h}"
            );
            for forbidden in ['◈', '▸', '⚠', '┄', '◎', '⚑', '⌘'] {
                assert!(
                    !welcome.contains(forbidden),
                    "found non-Consolas glyph '{forbidden}' in AI Chat welcome at {w}x{h}"
                );
            }
        }

        // Deliver an assistant response that invoked multiple tools and verify badge at 140x40 & 100x30.
        ui.chat_messages.push(ChatMessage {
            id: 1,
            timestamp: Utc::now(),
            role: ChatRole::User,
            content: "Inspect errors and look up 185.220.101.14".to_string(),
            latency_ms: None,
            model_name: None,
            tools_used: Vec::new(),
            attached_item: None,
        });
        ui.on_chat_response(AiChatResponse {
            request_id: 1,
            reply: Ok(
                "- Found 3 logged errors including Port Scan and DNS NXDOMAIN.\n- 185.220.101.14 is associated with an external relay."
                    .to_string(),
            ),
            latency_ms: 980,
            model_name: "Qwen3-4B-Instruct-2507 (Q4_K_M)".to_string(),
            tools_used: vec![
                "query_errors".to_string(),
                "lookup_ip_intel".to_string(),
                "web_search".to_string(),
            ],
        });

        for (w, h) in [(140u16, 40u16), (100u16, 30u16)] {
            let rendered = render_to_string(&mut ui, &snapshot, w, h);
            assert!(
                rendered.contains("[tools: query_errors, lookup_ip_intel, web_search]"),
                "missing tools badge at {w}x{h}:\n{rendered}"
            );
            assert!(
                rendered.contains("* NETWATCH"),
                "missing assistant header at {w}x{h}"
            );
            assert!(
                !rendered.contains("NETWATCH AI"),
                "legacy NETWATCH AI header present at {w}x{h}"
            );
            for forbidden in ['◈', '▸', '⚠', '┄', '◎', '⚑', '⌘'] {
                assert!(
                    !rendered.contains(forbidden),
                    "found non-Consolas glyph '{forbidden}' in AI Chat transcript at {w}x{h}"
                );
            }
        }

        // System error notice must not render a tools badge even if tools_used was populated.
        ui.on_chat_response(AiChatResponse {
            request_id: 2,
            reply: Err("Upstream backend unreachable".to_string()),
            latency_ms: 120,
            model_name: "Qwen3-4B".to_string(),
            tools_used: vec!["should_not_render".to_string()],
        });
        let err_frame = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(err_frame.contains("Upstream backend unreachable"));
        assert!(!err_frame.contains("should_not_render"));

        // Verify [7] AI Chat remains clearly visible across 100–140 col terminals, even with large counts.
        let mut busy_snapshot = mock_snapshot();
        busy_snapshot.errors = (0..125).map(|_| snapshot.errors[0].clone()).collect();
        busy_snapshot.origins = (0..110).map(|_| snapshot.origins[0].clone()).collect();
        busy_snapshot.destinations = (0..240).map(|_| snapshot.destinations[0].clone()).collect();
        ui.active_tab = ActiveTab::Dashboard;
        ui.chat_unread = true;
        for w in [100u16, 110, 120, 130, 140] {
            let frame_str = render_to_string(&mut ui, &busy_snapshot, w, 30);
            assert!(
                frame_str.contains("[7] AI Chat ●"),
                "tab '[7] AI Chat ●' clipped or missing at width {w}:\n{}",
                frame_str.lines().take(3).collect::<Vec<_>>().join("\n")
            );
        }
    }

    #[test]
    fn f11_toggles_fullscreen_from_every_mode_and_renders_header_badge() {
        let snapshot = mock_snapshot();
        let mut ui = UiState::new();
        assert!(!ui.is_fullscreen);

        // 1. From Dashboard
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::F(11), KeyModifiers::NONE), &snapshot);
        assert!(matches!(cmd, UiCommand::ToggleFullscreen));

        // 2. From Detail Inspector Modal
        ui.switch_tab(ActiveTab::ThreatQueue);
        ui.show_detail_modal = true;
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::F(11), KeyModifiers::NONE), &snapshot);
        assert!(matches!(cmd, UiCommand::ToggleFullscreen));
        ui.show_detail_modal = false;

        // 3. From Help Modal
        ui.show_help_modal = true;
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::F(11), KeyModifiers::NONE), &snapshot);
        assert!(matches!(cmd, UiCommand::ToggleFullscreen));
        ui.show_help_modal = false;

        // 4. From Search Mode
        ui.search_active = true;
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::F(11), KeyModifiers::NONE), &snapshot);
        assert!(matches!(cmd, UiCommand::ToggleFullscreen));
        ui.search_active = false;

        // 5. From AI Chat INSERT mode
        ui.switch_tab(ActiveTab::AiChat);
        assert!(ui.chat_input_focused);
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::F(11), KeyModifiers::NONE), &snapshot);
        assert!(matches!(cmd, UiCommand::ToggleFullscreen));

        // Repeat events on F11 should not cause flicker
        let mut rep = KeyEvent::new(KeyCode::F(11), KeyModifiers::NONE);
        rep.kind = KeyEventKind::Repeat;
        assert!(matches!(ui.handle_key(rep, &snapshot), UiCommand::None));

        // Header badge renders [F11 FULL] when active and disappears when inactive
        ui.set_fullscreen(true);
        assert!(ui.is_fullscreen);
        for (w, h) in [(140u16, 40u16), (100u16, 30u16)] {
            ui.active_tab = ActiveTab::Dashboard;
            let frame_dash = render_to_string(&mut ui, &snapshot, w, h);
            assert!(
                frame_dash.contains("[F11 FULL]"),
                "missing [F11 FULL] badge on Dashboard at {w}x{h}"
            );
            assert!(
                frame_dash.contains("[F11] Full"),
                "missing [F11] Full bottom bar hint at {w}x{h}"
            );

            ui.switch_tab(ActiveTab::AiChat);
            let frame_chat = render_to_string(&mut ui, &snapshot, w, h);
            assert!(
                frame_chat.contains("[F11 FULL]"),
                "missing [F11 FULL] badge on AI Chat at {w}x{h}"
            );
        }

        ui.set_fullscreen(false);
        assert!(!ui.is_fullscreen);
        let frame_normal = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(!frame_normal.contains("[F11 FULL]"));
    }

    #[test]
    fn context_aware_sorted_list_export_e_and_all_lists_export_shift_e() {
        let snapshot = mock_snapshot();
        let mut ui = UiState::new();

        // Set distinctive sort/filter/search states so conversions are thoroughly verified.
        ui.queue_filter = QueueFilter::Suspicious;
        ui.queue_sort = QueueSort::Volume;
        ui.origins_sort = EndpointSort::Bytes;
        ui.destinations_sort = EndpointSort::Errors;
        ui.search_query = "svchost".to_string();

        // Tab 2: Threat Queue -> ExportList(ThreatQueue { filter, sort, search })
        ui.switch_tab(ActiveTab::ThreatQueue);
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            cmd,
            UiCommand::Action(UserAction::ExportList(ExportListTarget::ThreatQueue {
                filter: ExportQueueFilter::Suspicious,
                sort: ExportQueueSort::Volume,
                ref search,
            })) if search == "svchost"
        ));

        // Tab 3: Origins -> ExportList(Origins { sort, search })
        ui.switch_tab(ActiveTab::Origins);
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            cmd,
            UiCommand::Action(UserAction::ExportList(ExportListTarget::Origins {
                sort: ExportEndpointSort::Bytes,
                ref search,
            })) if search == "svchost"
        ));

        // Tab 4: Destinations -> ExportList(Destinations { sort, search })
        ui.switch_tab(ActiveTab::Destinations);
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            cmd,
            UiCommand::Action(UserAction::ExportList(ExportListTarget::Destinations {
                sort: ExportEndpointSort::Errors,
                ref search,
            })) if search == "svchost"
        ));

        // Tab 5: Errors -> ExportList(Errors { search })
        ui.switch_tab(ActiveTab::Errors);
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            cmd,
            UiCommand::Action(UserAction::ExportList(ExportListTarget::Errors {
                ref search,
            })) if search == "svchost"
        ));

        // Tab 6: Live Stream -> ExportList(LiveStream { search })
        ui.switch_tab(ActiveTab::LiveStream);
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            cmd,
            UiCommand::Action(UserAction::ExportList(ExportListTarget::LiveStream {
                ref search,
            })) if search == "svchost"
        ));

        // Tab 1: Dashboard -> ExportList(AllSortedThreatLists { queue_sort, endpoint_sort })
        ui.switch_tab(ActiveTab::Dashboard);
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            cmd,
            UiCommand::Action(UserAction::ExportList(
                ExportListTarget::AllSortedThreatLists {
                    queue_sort: ExportQueueSort::Volume,
                    endpoint_sort: ExportEndpointSort::Errors,
                }
            ))
        ));

        // Tab 7: AI Chat in NAV mode -> ExportList(AllSortedThreatLists { .. })
        ui.switch_tab(ActiveTab::AiChat);
        ui.chat_input_focused = false;
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            cmd,
            UiCommand::Action(UserAction::ExportList(
                ExportListTarget::AllSortedThreatLists {
                    queue_sort: ExportQueueSort::Volume,
                    endpoint_sort: ExportEndpointSort::Errors,
                }
            ))
        ));

        // Shift+E ('E') dispatches AllSortedThreatLists from EVERY non-typing tab
        ui.set_machine_discovery(MachineDiscovery::default());
        for tab in ActiveTab::ALL {
            ui.switch_tab(tab);
            if tab == ActiveTab::AiChat {
                ui.chat_input_focused = false;
            }
            let cmd = ui.handle_key(
                KeyEvent::new(KeyCode::Char('E'), KeyModifiers::SHIFT),
                &snapshot,
            );
            assert!(
                matches!(
                    cmd,
                    UiCommand::Action(UserAction::ExportList(
                        ExportListTarget::AllSortedThreatLists {
                            queue_sort: ExportQueueSort::Volume,
                            endpoint_sort: ExportEndpointSort::Errors,
                        }
                    ))
                ),
                "Shift+E failed on tab {:?}",
                tab
            );
        }

        // In AI Chat INSERT mode, 'e' and 'E' type into chat_input instead of exporting
        ui.switch_tab(ActiveTab::AiChat);
        assert!(ui.chat_input_focused);
        assert!(matches!(
            ui.handle_key(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE), &snapshot),
            UiCommand::None
        ));
        assert!(matches!(
            ui.handle_key(KeyEvent::new(KeyCode::Char('E'), KeyModifiers::SHIFT), &snapshot),
            UiCommand::None
        ));
        assert_eq!(ui.chat_input, "eE");
    }

    #[test]
    fn individual_item_export_x_works_across_tabs_detail_modal_and_empty_selection() {
        let snapshot = mock_snapshot();
        let mut ui = UiState::new();

        // Tab 2: Threat Queue -> QueueItem(1), then move down -> QueueItem(2)
        ui.switch_tab(ActiveTab::ThreatQueue);
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            cmd,
            UiCommand::Action(UserAction::ExportItem(ExportItemTarget::QueueItem(1)))
        ));
        ui.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE), &snapshot);
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            cmd,
            UiCommand::Action(UserAction::ExportItem(ExportItemTarget::QueueItem(2)))
        ));

        // Inside Detail Modal on Threat Queue -> QueueItem(2)
        ui.show_detail_modal = true;
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            cmd,
            UiCommand::Action(UserAction::ExportItem(ExportItemTarget::QueueItem(2)))
        ));
        ui.show_detail_modal = false;

        // Tab 3: Origins (sorted by Risk: susp_ip 45.133.1.77 is first!)
        ui.switch_tab(ActiveTab::Origins);
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            cmd,
            UiCommand::Action(UserAction::ExportItem(ExportItemTarget::Origin(ip)))
                if ip == IpAddr::V4(Ipv4Addr::new(45, 133, 1, 77))
        ));

        // Tab 4: Destinations (sorted by Risk: threat_ip 185.220.101.14 is first!)
        ui.switch_tab(ActiveTab::Destinations);
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            cmd,
            UiCommand::Action(UserAction::ExportItem(ExportItemTarget::Destination(ip)))
                if ip == IpAddr::V4(Ipv4Addr::new(185, 220, 101, 14))
        ));

        // Inside Detail Modal on Destinations -> ExportItem(Destination(..))
        ui.show_detail_modal = true;
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            cmd,
            UiCommand::Action(UserAction::ExportItem(ExportItemTarget::Destination(ip)))
                if ip == IpAddr::V4(Ipv4Addr::new(185, 220, 101, 14))
        ));
        ui.show_detail_modal = false;

        // Tab 5: Errors -> Error(101)
        ui.switch_tab(ActiveTab::Errors);
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            cmd,
            UiCommand::Action(UserAction::ExportItem(ExportItemTarget::Error(101)))
        ));

        // Tab 6: Live Stream -> StreamEvent(9001)
        ui.switch_tab(ActiveTab::LiveStream);
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            cmd,
            UiCommand::Action(UserAction::ExportItem(ExportItemTarget::StreamEvent(9001)))
        ));

        // Inside Detail Modal on Live Stream -> StreamEvent(9001)
        ui.show_detail_modal = true;
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            cmd,
            UiCommand::Action(UserAction::ExportItem(ExportItemTarget::StreamEvent(9001)))
        ));
        ui.show_detail_modal = false;

        // Inside Detail Modal opened from Dashboard -> exports top urgent QueueItem(1)
        ui.switch_tab(ActiveTab::Dashboard);
        ui.show_detail_modal = true;
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            cmd,
            UiCommand::Action(UserAction::ExportItem(ExportItemTarget::QueueItem(1)))
        ));
        ui.show_detail_modal = false;

        // Nothing selected -> helpful toast "No item selected to export"
        let empty = AppSnapshot::default();
        ui.switch_tab(ActiveTab::ThreatQueue);
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE), &empty);
        assert!(matches!(cmd, UiCommand::None));
        assert_eq!(
            ui.toast.as_ref().map(|t| t.message.as_str()),
            Some("No item selected to export")
        );

        // Verify visible key hints across ThreatQueue inspector, bottom bar, Detail Modal, and Help Modal
        ui.toast = None;
        for (w, h) in [(140u16, 40u16), (100u16, 30u16)] {
            ui.switch_tab(ActiveTab::ThreatQueue);
            let q_frame = render_to_string(&mut ui, &snapshot, w, h);
            assert!(q_frame.contains("[x] Item"), "missing [x] Item in inspector at {w}x{h}");
            assert!(q_frame.contains("[e] List"), "missing [e] List in inspector at {w}x{h}");
            assert!(q_frame.contains("[e] ExpList"), "missing [e] ExpList in bottom bar at {w}x{h}");
            assert!(q_frame.contains("[E] ExpAll"), "missing [E] ExpAll in bottom bar at {w}x{h}");
            assert!(q_frame.contains("[x] ExpItem"), "missing [x] ExpItem in bottom bar at {w}x{h}");
            assert!(q_frame.contains("[F11] Full"), "missing [F11] Full in bottom bar at {w}x{h}");

            for tab in [
                ActiveTab::ThreatQueue,
                ActiveTab::Origins,
                ActiveTab::Errors,
                ActiveTab::LiveStream,
            ] {
                ui.switch_tab(tab);
                ui.show_detail_modal = true;
                let d_frame = render_to_string(&mut ui, &snapshot, w, h);
                assert!(
                    d_frame.contains("[x] Export Item"),
                    "missing [x] Export Item in Detail Modal footer for {:?} at {w}x{h}",
                    tab
                );
                ui.show_detail_modal = false;
            }

            ui.show_help_modal = true;
            let h_frame = render_to_string(&mut ui, &snapshot, w, h);
            assert!(
                h_frame.contains("Export active sorted list"),
                "missing [e] help doc at {w}x{h}"
            );
            assert!(
                h_frame.contains("Export all sorted threat lists"),
                "missing [E] help doc at {w}x{h}"
            );
            assert!(
                h_frame.contains("Export selected individual item"),
                "missing [x] help doc at {w}x{h}"
            );
            assert!(
                h_frame.contains("Toggle full-screen mode"),
                "missing [F11] help doc at {w}x{h}"
            );
            ui.show_help_modal = false;
        }
    }

    #[test]
    fn live_stream_auto_scroll_lock_and_manual_pause_semantics() {
        let mut snapshot = mock_snapshot();
        let mut ui = UiState::new();
        ui.switch_tab(ActiveTab::LiveStream);

        // Live at row 0 -> shows LIVE, not frozen
        let live_frame = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(live_frame.contains("LIVE"));
        assert!(!ui.stream_is_frozen());
        assert!(!ui.stream_scroll_locked);
        assert!(!ui.stream_manual_paused);

        // Scroll down to row 1 (#9002) -> automatically scroll-locks without Space!
        ui.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE), &snapshot);
        assert!(ui.stream_scroll_locked);
        assert!(!ui.stream_manual_paused);
        assert!(ui.stream_is_frozen());

        // Prepend two brand-new events (#9003, #9004) to snapshot.live_stream
        let mut ev_9003 = snapshot.live_stream[0].clone();
        ev_9003.id = 9003;
        ev_9003.hostname = Some("new-live-stream-1.example".to_string());
        let mut ev_9004 = snapshot.live_stream[0].clone();
        ev_9004.id = 9004;
        ev_9004.hostname = Some("new-live-stream-2.example".to_string());
        snapshot.live_stream.insert(0, ev_9003);
        snapshot.live_stream.insert(0, ev_9004);

        // Frozen selection MUST stay pinned on #9002 (zero pushdown!)
        let x_cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            x_cmd,
            UiCommand::Action(UserAction::ExportItem(ExportItemTarget::StreamEvent(9002)))
        ));
        let p_cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            p_cmd,
            UiCommand::Action(UserAction::PromoteStreamEventToQueue(9002))
        ));
        assert!(matches!(
            ui.resolve_detail_target(&snapshot),
            Some(DetailTarget::Stream(ev)) if ev.id == 9002
        ));

        for (w, h) in [(140u16, 40u16), (100u16, 30u16)] {
            let locked_frame = render_to_string(&mut ui, &snapshot, w, h);
            assert!(
                locked_frame.contains("SCROLL LOCKED (+2 new)"),
                "missing SCROLL LOCKED (+2 new) on Live Stream at {w}x{h}"
            );
            assert!(
                !locked_frame.contains("new-live-stream-2.example"),
                "new live event leaked into frozen stream at {w}x{h}"
            );
        }

        // Scroll back to row 0 ('k') -> automatically unlocks back to LIVE and sees #9004!
        ui.handle_key(KeyEvent::new(KeyCode::Char('k'), KeyModifiers::NONE), &snapshot);
        assert!(!ui.stream_scroll_locked);
        assert!(!ui.stream_is_frozen());
        assert!(matches!(
            ui.resolve_detail_target(&snapshot),
            Some(DetailTarget::Stream(ev)) if ev.id == 9004
        ));
        let resumed_frame = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(resumed_frame.contains("LIVE"));
        assert!(resumed_frame.contains("new-live-stream-2.example"));

        // Lock via scroll down, then press Space -> jumps cleanly to row 0 and resumes LIVE!
        ui.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE), &snapshot);
        assert!(ui.stream_scroll_locked);
        ui.handle_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE), &snapshot);
        assert!(!ui.stream_is_frozen());
        assert!(!ui.stream_scroll_locked);
        assert!(!ui.stream_manual_paused);
        assert_eq!(ui.stream_table.selected(), Some(0));

        // Manual pause via Space at row 0 stays paused even after scrolling down and back to 0!
        ui.handle_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE), &snapshot);
        assert!(ui.stream_manual_paused);
        assert!(!ui.stream_scroll_locked);
        let mut ev_9005 = snapshot.live_stream[0].clone();
        ev_9005.id = 9005;
        snapshot.live_stream.insert(0, ev_9005);

        let paused_frame = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(paused_frame.contains("PAUSED (+1 new)"));

        ui.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE), &snapshot);
        assert!(ui.stream_manual_paused && ui.stream_scroll_locked);
        ui.handle_key(KeyEvent::new(KeyCode::Char('k'), KeyModifiers::NONE), &snapshot);
        assert!(ui.stream_manual_paused);
        assert!(!ui.stream_scroll_locked);
        assert!(ui.stream_is_frozen());

        // Space resumes LIVE from manual pause
        ui.handle_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE), &snapshot);
        assert!(!ui.stream_is_frozen());
        assert!(matches!(
            ui.resolve_detail_target(&snapshot),
            Some(DetailTarget::Stream(ev)) if ev.id == 9005
        ));
    }

    #[test]
    fn errors_queue_origins_destinations_scroll_lock_prevents_pushdown() {
        let mut snapshot = mock_snapshot();
        let mut ui = UiState::new();

        // --- 1. Tab [5] Errors ---
        ui.switch_tab(ActiveTab::Errors);
        let _ = render_to_string(&mut ui, &snapshot, 140, 40);
        // Move to row 1 (Error #102) -> auto-locks!
        ui.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE), &snapshot);
        assert!(ui.frozen_errors.is_some());

        // Prepend two new errors (#104, #105)
        let mut err_104 = snapshot.errors[0].clone();
        err_104.id = 104;
        err_104.detail = "BRAND-NEW-ERR-104".to_string();
        let mut err_105 = snapshot.errors[0].clone();
        err_105.id = 105;
        err_105.detail = "BRAND-NEW-ERR-105".to_string();
        snapshot.errors.insert(0, err_104);
        snapshot.errors.insert(0, err_105);

        // Selection, Detail Modal (Enter), and Export (x) MUST target exact frozen Error #102!
        assert!(matches!(
            ui.resolve_detail_target(&snapshot),
            Some(DetailTarget::Error(e)) if e.id == 102
        ));
        let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            cmd,
            UiCommand::Action(UserAction::ExportItem(ExportItemTarget::Error(102)))
        ));
        for (w, h) in [(140u16, 40u16), (100u16, 30u16)] {
            let ef = render_to_string(&mut ui, &snapshot, w, h);
            assert!(
                ef.contains("SCROLL LOCKED (+2 new) [g/↑: Live]"),
                "missing Errors lock pill at {w}x{h}"
            );
            assert!(
                !ef.contains("BRAND-NEW-ERR-105"),
                "new live error pushed into locked Errors table at {w}x{h}"
            );
        }

        // Scroll up to row 0 ('k') -> unlocks and displays #105 at row 0!
        ui.handle_key(KeyEvent::new(KeyCode::Char('k'), KeyModifiers::NONE), &snapshot);
        assert!(ui.frozen_errors.is_none());
        assert!(matches!(
            ui.resolve_detail_target(&snapshot),
            Some(DetailTarget::Error(e)) if e.id == 105
        ));

        // Mouse click on row 1 locks; mouse click on row 0 unlocks!
        let _ = render_to_string(&mut ui, &snapshot, 140, 40);
        let body = ui.table_body_area;
        ui.handle_mouse(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: body.x + 2,
                row: body.y + 1,
                modifiers: KeyModifiers::NONE,
            },
            &snapshot,
        );
        assert!(ui.frozen_errors.is_some());
        assert_eq!(ui.errors_table.selected(), Some(1));
        ui.handle_mouse(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: body.x + 2,
                row: body.y,
                modifiers: KeyModifiers::NONE,
            },
            &snapshot,
        );
        assert!(ui.frozen_errors.is_none());
        assert_eq!(ui.errors_table.selected(), Some(0));

        // --- 2. Tab [2] Threat Queue + Smart Triage Mutation Sync while Locked ---
        ui.switch_tab(ActiveTab::ThreatQueue);
        // Move to row 1 (#2, Suspicious, risk 64) -> locks!
        ui.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE), &snapshot);
        assert!(ui.frozen_queue.is_some());
        assert_eq!(ui.selected_queue_item(&snapshot).map(|q| q.id), Some(2));

        // Prepend brand-new highest-risk Threat #99 (risk 99)
        let mut q99 = snapshot.queue[0].clone();
        q99.id = 99;
        q99.risk_score = 99;
        q99.hostname = Some("incoming-c2-99.invalid".to_string());
        snapshot.queue.insert(0, q99);

        // Selection, Enter, and x stay pinned on frozen #2 (NO pushdown from #99!)
        assert_eq!(ui.selected_queue_item(&snapshot).map(|q| q.id), Some(2));
        let x_q = ui.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            x_q,
            UiCommand::Action(UserAction::ExportItem(ExportItemTarget::QueueItem(2)))
        ));
        for (w, h) in [(140u16, 40u16), (100u16, 30u16)] {
            let qf = render_to_string(&mut ui, &snapshot, w, h);
            assert!(
                qf.contains("SCROLL LOCKED (+1 new) [g/↑: Live]")
                    || qf.contains("LOCKED (+1 new) [g/↑: Live]"),
                "missing Queue lock badge at {w}x{h}"
            );
            // The crimson Threat Alert strip (row 3) announces incoming Threat #99,
            // while the scroll-locked Threat Queue workspace (rows 4+) must NOT push it into the table!
            let alert_row = qf.lines().nth(3).unwrap_or("");
            assert!(
                alert_row.contains("THREAT ALERT"),
                "expected Threat Alert strip at row 3 for incoming Threat #99 at {w}x{h}"
            );
            let workspace_rows: String = qf.lines().skip(4).collect::<Vec<_>>().join("\n");
            assert!(
                !workspace_rows.contains("incoming-c2-99.invalid"),
                "live Threat #99 pushed into locked Threat Queue table at {w}x{h}"
            );
        }

        // Smart mutation sync while locked: Dismiss -> Reassess -> Flag -> Verify on #2 in place!
        let d_cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(d_cmd, UiCommand::Action(UserAction::DismissQueueItem(2))));
        assert_eq!(
            ui.selected_queue_item(&snapshot).map(|q| (q.id, q.verdict)),
            Some((2, TrustVerdict::Dismissed))
        );

        let a_cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(a_cmd, UiCommand::Action(UserAction::ReassessQueueItem(2))));
        assert_eq!(
            ui.selected_queue_item(&snapshot).map(|q| (q.id, q.verdict)),
            Some((2, TrustVerdict::PendingAi))
        );

        let f_cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(f_cmd, UiCommand::Action(UserAction::FlagThreatQueueItem(2))));
        assert_eq!(
            ui.selected_queue_item(&snapshot).map(|q| (q.id, q.verdict)),
            Some((2, TrustVerdict::Threat))
        );

        // Verify removes #2 from frozen_queue in place -> stays locked on #3 (row 1), NOT #99!
        let v_cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(v_cmd, UiCommand::Action(UserAction::VerifyQueueItem(2))));
        assert!(ui.frozen_queue.is_some());
        assert_eq!(ui.selected_queue_item(&snapshot).map(|q| q.id), Some(3));

        // Pressing 'g' unlocks back to live -> row 0 is now #99!
        ui.handle_key(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE), &snapshot);
        assert!(ui.frozen_queue.is_none());
        assert_eq!(ui.selected_queue_item(&snapshot).map(|q| q.id), Some(99));

        // Sort ('s') and Filter ('t') reset selection to 0 and unlock
        ui.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE), &snapshot);
        assert!(ui.frozen_queue.is_some());
        ui.handle_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE), &snapshot);
        assert!(ui.frozen_queue.is_none());
        assert_eq!(ui.queue_table.selected(), Some(0));

        ui.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE), &snapshot);
        assert!(ui.frozen_queue.is_some());
        ui.handle_key(KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE), &snapshot);
        assert!(ui.frozen_queue.is_none());
        assert_eq!(ui.queue_table.selected(), Some(0));

        // --- 3. Tab [3] Origins ---
        ui.switch_tab(ActiveTab::Origins);
        // Sorted by Risk: row 0 = 45.133.1.77 (risk 64), row 1 = 192.168.1.42 (risk 8)
        ui.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE), &snapshot);
        assert!(ui.frozen_origins.is_some());
        let expected_origin = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42));

        let new_origin_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));
        let mut new_orig = snapshot.origins[1].clone();
        new_orig.ip = new_origin_ip;
        new_orig.risk_score = 98;
        new_orig.verdict = TrustVerdict::Threat;
        snapshot.origins.insert(0, new_orig);

        let x_orig = ui.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            x_orig,
            UiCommand::Action(UserAction::ExportItem(ExportItemTarget::Origin(ip)))
                if ip == expected_origin
        ));
        let orig_frame = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(orig_frame.contains("SCROLL LOCKED (+1 new) [g/↑: Live]"));
        assert!(!orig_frame.contains("203.0.113.55"));

        ui.handle_key(KeyEvent::new(KeyCode::Char('k'), KeyModifiers::NONE), &snapshot);
        assert!(ui.frozen_origins.is_none());
        let x_orig_live =
            ui.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            x_orig_live,
            UiCommand::Action(UserAction::ExportItem(ExportItemTarget::Origin(ip)))
                if ip == new_origin_ip
        ));

        // --- 4. Tab [4] Destinations ---
        ui.switch_tab(ActiveTab::Destinations);
        // Sorted by Risk: row 0 = 185.220.101.14 (risk 92), row 1 = 140.82.112.4 (risk 5)
        ui.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE), &snapshot);
        assert!(ui.frozen_destinations.is_some());
        let expected_dest = IpAddr::V4(Ipv4Addr::new(140, 82, 112, 4));

        let new_dest_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
        let mut new_dest = snapshot.destinations[0].clone();
        new_dest.ip = new_dest_ip;
        new_dest.risk_score = 99;
        snapshot.destinations.insert(0, new_dest);

        let x_dest = ui.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            x_dest,
            UiCommand::Action(UserAction::ExportItem(ExportItemTarget::Destination(ip)))
                if ip == expected_dest
        ));
        let dest_frame = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(dest_frame.contains("SCROLL LOCKED (+1 new) [g/↑: Live]"));
        assert!(!dest_frame.contains("198.51.100.99"));

        ui.handle_key(KeyEvent::new(KeyCode::Home, KeyModifiers::NONE), &snapshot);
        assert!(ui.frozen_destinations.is_none());
        let x_dest_live =
            ui.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            x_dest_live,
            UiCommand::Action(UserAction::ExportItem(ExportItemTarget::Destination(ip)))
                if ip == new_dest_ip
        ));
    }

    #[test]
    fn dashboard_activity_feed_scroll_lock_and_resume_live() {
        let mut snapshot = mock_snapshot();
        let mut ui = UiState::new();
        assert_eq!(ui.active_tab, ActiveTab::Dashboard);
        assert_eq!(ui.dashboard_feed_scroll, 0);
        assert!(ui.frozen_dashboard_feed.is_none());

        // Live render at scroll == 0 shows no LOCKED badge
        let live_frame = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(live_frame.contains("Recent Errors & AI Activity Feed"));
        assert!(!live_frame.contains("LOCKED"));

        // Scroll down ('j') -> freezes feed at scroll == 1
        ui.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.dashboard_feed_scroll, 1);
        assert!(ui.frozen_dashboard_feed.is_some());

        // Prepend two brand-new live entries (one activity_log + one error)
        let later = Utc::now() + chrono::Duration::seconds(5);
        snapshot.activity_log.insert(
            0,
            ActivityEntry {
                timestamp: later,
                severity: Severity::Critical,
                source: "AI-TRIAGE".to_string(),
                message: "NEW-LIVE-ACTIVITY-ALPHA".to_string(),
            },
        );
        let mut new_err = snapshot.errors[0].clone();
        new_err.id = 777;
        new_err.timestamp = later;
        new_err.detail = "NEW-LIVE-ERROR-BETA".to_string();
        snapshot.errors.insert(0, new_err);

        // Render at both 140x40 and 100x30: shows LOCKED (+2 new) [g/↑: Live] and blocks pushdown!
        for (w, h) in [(140u16, 40u16), (100u16, 30u16)] {
            let locked = render_to_string(&mut ui, &snapshot, w, h);
            assert!(
                locked.contains("LOCKED (+2 new) [g/↑: Live]"),
                "missing Dashboard feed LOCKED badge at {w}x{h}"
            );
            assert!(
                !locked.contains("NEW-LIVE-ACTIVITY-ALPHA"),
                "live activity pushed into locked Dashboard feed at {w}x{h}"
            );
            assert!(
                !locked.contains("NEW-LIVE-ERROR-BETA"),
                "live error pushed into locked Dashboard feed at {w}x{h}"
            );
        }

        // Scroll back to top ('k') -> unlocks and immediately renders the live entries!
        ui.handle_key(KeyEvent::new(KeyCode::Char('k'), KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.dashboard_feed_scroll, 0);
        assert!(ui.frozen_dashboard_feed.is_none());
        let resumed = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(!resumed.contains("LOCKED"));
        assert!(resumed.contains("NEW-LIVE-ACTIVITY-ALPHA"));

        // Mouse wheel down locks; 'g' unlocks cleanly
        ui.handle_mouse(
            MouseEvent {
                kind: MouseEventKind::ScrollDown,
                column: 100,
                row: 30,
                modifiers: KeyModifiers::NONE,
            },
            &snapshot,
        );
        assert_eq!(ui.dashboard_feed_scroll, 1);
        assert!(ui.frozen_dashboard_feed.is_some());

        ui.handle_key(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.dashboard_feed_scroll, 0);
        assert!(ui.frozen_dashboard_feed.is_none());
    }

    #[test]
    fn ai_chat_scroll_lock_pins_viewport_on_new_response_and_clears_on_bottom() {
        let snapshot = mock_snapshot();
        let mut ui = UiState::new();
        ui.switch_tab(ActiveTab::AiChat);

        for i in 1..=12 {
            ui.chat_messages.push(ChatMessage {
                id: i * 2 - 1,
                timestamp: Utc::now(),
                role: ChatRole::User,
                content: format!("Prompt #{i}: inspect session {i}"),
                latency_ms: None,
                model_name: None,
                tools_used: Vec::new(),
                attached_item: None,
            });
            ui.chat_messages.push(ChatMessage {
                id: i * 2,
                timestamp: Utc::now(),
                role: ChatRole::Assistant,
                content: format!(
                    "- Analysis #{i}: detailed report line for host 185.220.101.{i}.\n- Action #{i}: continue monitoring."
                ),
                latency_ms: Some(300 + i * 20),
                model_name: Some("Qwen3-4B-Instruct-2507".to_string()),
                tools_used: Vec::new(),
                attached_item: None,
            });
        }

        // Initial render at bottom
        let _ = render_to_string(&mut ui, &snapshot, 100, 30);
        assert!(ui.chat_max_scroll > 10);
        assert_eq!(ui.chat_scroll_from_bottom, 0);

        // Scroll up so user is reading earlier messages
        ui.handle_key(KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE), &snapshot);
        ui.handle_key(KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE), &snapshot);
        let before_frame = render_to_string(&mut ui, &snapshot, 100, 30);
        assert!(ui.chat_scroll_from_bottom > 0);
        let pinned_top_before = ui
            .chat_max_scroll
            .saturating_sub(ui.chat_scroll_from_bottom);
        assert!(before_frame.contains("↑ SCROLLED"));

        // Incoming AI reply MUST NOT reset chat_scroll_from_bottom to 0!
        ui.on_chat_response(AiChatResponse {
            request_id: 500,
            reply: Ok(
                "- BRAND-NEW-REPLY-LINE-1\n- BRAND-NEW-REPLY-LINE-2\n- BRAND-NEW-REPLY-LINE-3"
                    .to_string(),
            ),
            latency_ms: 910,
            model_name: "Qwen3-4B-Instruct-2507".to_string(),
            tools_used: vec!["query_errors".to_string()],
        });
        assert!(ui.chat_scroll_from_bottom > 0);
        assert!(ui.chat_new_below);
        assert_eq!(ui.chat_pinned_scroll_top, Some(pinned_top_before));

        // First render after response keeps EXACT same scroll_top (zero 1-frame jump!)
        let after_frame = render_to_string(&mut ui, &snapshot, 100, 30);
        assert!(ui.chat_pinned_scroll_top.is_none());
        let scroll_top_after = ui
            .chat_max_scroll
            .saturating_sub(ui.chat_scroll_from_bottom);
        assert_eq!(
            scroll_top_after, pinned_top_before,
            "viewport top line shifted after new AI Chat message"
        );
        assert!(after_frame.contains("↓ NEW MSG [G/End]"));
        assert!(!after_frame.contains("BRAND-NEW-REPLY-LINE-1"));

        // Verify Consolas-safe glyphs in AI Chat header with ↓ NEW MSG badge
        for forbidden in ['◈', '▸', '⚠', '┄', '◎', '⚑', '⌘'] {
            assert!(
                !after_frame.contains(forbidden),
                "found non-Consolas glyph '{forbidden}' in AI Chat with ↓ NEW MSG badge"
            );
        }

        // Pressing Esc -> End jumps to bottom and clears chat_new_below
        ui.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), &snapshot);
        ui.handle_key(KeyEvent::new(KeyCode::End, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.chat_scroll_from_bottom, 0);
        assert!(!ui.chat_new_below);
        let bottom_frame = render_to_string(&mut ui, &snapshot, 100, 30);
        assert!(bottom_frame.contains("BRAND-NEW-REPLY-LINE-1"));
        assert!(!bottom_frame.contains("↓ NEW MSG [G/End]"));

        // Verify Help modal documents automatic scroll-lock cleanly at both 140x40 and 100x30
        for (w, h) in [(140u16, 40u16), (100u16, 30u16)] {
            ui.show_help_modal = true;
            let help = render_to_string(&mut ui, &snapshot, w, h);
            assert!(
                help.contains("Scrolling away from top/live"),
                "missing scroll-lock note in Help modal at {w}x{h}"
            );
            assert!(
                help.contains("[g/↑]"),
                "missing [g/↑] hint in Help modal at {w}x{h}"
            );
            assert!(
                help.contains("[G in Chat]"),
                "missing [G in Chat] hint in Help modal at {w}x{h}"
            );
            ui.show_help_modal = false;
        }
    }

    #[test]
    fn scroll_speed_switch_and_fast_hold_modifiers_across_views() {
        let mut snapshot = mock_snapshot();
        // Populate 80 live stream events so multi-step movement has plenty of headroom.
        snapshot.live_stream = (0u64..80)
            .map(|i| {
                let mut ev = snapshot.live_stream[0].clone();
                ev.id = 10_000 - i;
                ev.hostname = Some(format!("host-{i}.example.net"));
                ev
            })
            .collect();

        let mut ui = UiState::new();
        ui.switch_tab(ActiveTab::LiveStream);
        let _ = render_to_string(&mut ui, &snapshot, 140, 40);
        assert_eq!(ui.scroll_speed, ScrollSpeed::Normal);

        // Normal 'j' moves 1 row; Shift+Down moves 5 rows; 'J' moves 5 rows; Ctrl+Up moves 5 rows up.
        ui.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.stream_table.selected(), Some(1));
        ui.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::SHIFT), &snapshot);
        assert_eq!(ui.stream_table.selected(), Some(6));
        ui.handle_key(KeyEvent::new(KeyCode::Char('J'), KeyModifiers::SHIFT), &snapshot);
        assert_eq!(ui.stream_table.selected(), Some(11));
        ui.handle_key(KeyEvent::new(KeyCode::Up, KeyModifiers::CONTROL), &snapshot);
        assert_eq!(ui.stream_table.selected(), Some(6));
        ui.handle_key(KeyEvent::new(KeyCode::Char('K'), KeyModifiers::SHIFT), &snapshot);
        assert_eq!(ui.stream_table.selected(), Some(1));

        // Shift+MouseWheel moves 5 rows at Normal speed.
        ui.handle_mouse(
            MouseEvent {
                kind: MouseEventKind::ScrollDown,
                column: 20,
                row: 12,
                modifiers: KeyModifiers::SHIFT,
            },
            &snapshot,
        );
        assert_eq!(ui.stream_table.selected(), Some(6));

        // Press 'S' switch: Normal (1x) -> Fast (5x) -> Turbo (10x) -> Normal (1x).
        ui.handle_key(KeyEvent::new(KeyCode::Char('S'), KeyModifiers::SHIFT), &snapshot);
        assert_eq!(ui.scroll_speed, ScrollSpeed::Fast);
        assert!(ui
            .toast
            .as_ref()
            .map(|t| t.message.contains("5x"))
            .unwrap_or(false));
        for (w, h) in [(140u16, 40u16), (100u16, 30u16)] {
            let f5 = render_to_string(&mut ui, &snapshot, w, h);
            assert!(
                f5.contains("SCROLL: 5x [S]"),
                "missing 5x scroll speed pill at {w}x{h}"
            );
        }

        // At Fast (5x): plain Down moves 5, Shift+Down moves 10.
        ui.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.stream_table.selected(), Some(11));
        ui.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::SHIFT), &snapshot);
        assert_eq!(ui.stream_table.selected(), Some(21));

        // Switch to Turbo (10x): plain Down moves 10, 'J' moves 20.
        ui.handle_key(KeyEvent::new(KeyCode::Char('S'), KeyModifiers::SHIFT), &snapshot);
        assert_eq!(ui.scroll_speed, ScrollSpeed::Turbo);
        let f10 = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(f10.contains("SCROLL: 10x [S]"));
        ui.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.stream_table.selected(), Some(31));
        ui.handle_key(KeyEvent::new(KeyCode::Char('J'), KeyModifiers::SHIFT), &snapshot);
        assert_eq!(ui.stream_table.selected(), Some(51));

        // Detail Modal respects S, J/K, and Shift+Down/Up.
        ui.show_detail_modal = true;
        ui.detail_scroll = 0;
        ui.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.detail_scroll, 10);
        ui.handle_key(KeyEvent::new(KeyCode::Char('J'), KeyModifiers::SHIFT), &snapshot);
        assert_eq!(ui.detail_scroll, 30);
        ui.handle_key(KeyEvent::new(KeyCode::Char('S'), KeyModifiers::SHIFT), &snapshot);
        assert_eq!(ui.scroll_speed, ScrollSpeed::Normal);
        ui.handle_key(KeyEvent::new(KeyCode::Up, KeyModifiers::SHIFT), &snapshot);
        assert_eq!(ui.detail_scroll, 25);
        ui.show_detail_modal = false;

        let f1 = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(!f1.contains("SCROLL: "));

        // AI Chat INSERT mode types 'S', 'J', 'K' normally without toggling scroll speed,
        // while Shift+Up scrolls the transcript faster!
        ui.switch_tab(ActiveTab::AiChat);
        for i in 1..=12 {
            ui.chat_messages.push(ChatMessage {
                id: i,
                timestamp: Utc::now(),
                role: ChatRole::Assistant,
                content: format!("Line A {i}\nLine B {i}\nLine C {i}"),
                latency_ms: Some(100),
                model_name: Some("Qwen3-4B".to_string()),
                tools_used: Vec::new(),
                attached_item: None,
            });
        }
        let _ = render_to_string(&mut ui, &snapshot, 100, 30);
        for ch in ['S', 'J', 'K'] {
            ui.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::SHIFT), &snapshot);
        }
        assert_eq!(ui.chat_input, "SJK");
        assert_eq!(ui.scroll_speed, ScrollSpeed::Normal);
        ui.handle_key(KeyEvent::new(KeyCode::Up, KeyModifiers::SHIFT), &snapshot);
        assert_eq!(ui.chat_scroll_from_bottom, 5);

        // Help modal documents S / J,K / PgUp/PgDn cleanly at both 140x40 and 100x30.
        ui.switch_tab(ActiveTab::LiveStream);
        for (w, h) in [(140u16, 40u16), (100u16, 30u16)] {
            ui.show_help_modal = true;
            let h_frame = render_to_string(&mut ui, &snapshot, w, h);
            assert!(
                h_frame.contains("S / J,K"),
                "missing S / J,K help entry at {w}x{h}"
            );
            assert!(
                h_frame.contains("Move highlight 1 full page"),
                "missing full-page PgUp/PgDn help entry at {w}x{h}"
            );
            assert!(
                h_frame.contains("Toggle full-screen mode"),
                "F11 help entry clipped at {w}x{h}"
            );
            ui.show_help_modal = false;
        }
    }

    #[test]
    fn page_down_and_page_up_move_highlight_by_full_visible_page_and_pin_selection() {
        let mut snapshot = mock_snapshot();
        snapshot.live_stream = (0u64..120)
            .map(|i| {
                let mut ev = snapshot.live_stream[0].clone();
                ev.id = 20_000 - i;
                ev.hostname = Some(format!("stream-{i}.example.net"));
                ev
            })
            .collect();
        snapshot.activity_log = (0u64..50)
            .map(|i| ActivityEntry {
                timestamp: Utc::now() - chrono::Duration::seconds(i as i64),
                severity: Severity::Info,
                source: "NET".to_string(),
                message: format!("Activity entry #{i}"),
            })
            .collect();

        let mut ui = UiState::new();
        ui.switch_tab(ActiveTab::LiveStream);
        let _ = render_to_string(&mut ui, &snapshot, 140, 40);

        let visible_rows = ui.table_body_area.height as usize;
        assert!(
            visible_rows >= 20,
            "expected >= 20 visible table rows at 140x40, got {visible_rows}"
        );
        let expected_page = visible_rows - 1;
        assert_eq!(ui.active_page_step() as usize, expected_page);

        // PageDown from row 0 moves highlight down a full visible page and scroll-locks!
        ui.handle_key(KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.stream_table.selected(), Some(expected_page));
        assert!(ui.stream_scroll_locked);
        assert!(ui.stream_is_frozen());
        let pinned_id = 20_000 - expected_page as u64;
        assert!(matches!(
            ui.resolve_detail_target(&snapshot),
            Some(DetailTarget::Stream(ev)) if ev.id == pinned_id
        ));

        // Prepend 5 brand-new live stream events -> highlighted item MUST stay pinned (zero shift)!
        for n in 1u64..=5 {
            let mut incoming = snapshot.live_stream[0].clone();
            incoming.id = 30_000 + n;
            incoming.hostname = Some(format!("brand-new-live-{n}.example.net"));
            snapshot.live_stream.insert(0, incoming);
        }
        let locked_frame = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(locked_frame.contains("SCROLL LOCKED (+5 new)"));
        assert!(!locked_frame.contains("brand-new-live-5.example.net"));
        assert_eq!(ui.stream_table.selected(), Some(expected_page));
        assert!(matches!(
            ui.resolve_detail_target(&snapshot),
            Some(DetailTarget::Stream(ev)) if ev.id == pinned_id
        ));

        // Second PageDown moves another full visible page inside the frozen list.
        ui.handle_key(KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.stream_table.selected(), Some(expected_page * 2));
        let pinned_id_2 = 20_000 - (expected_page * 2) as u64;
        assert!(matches!(
            ui.resolve_detail_target(&snapshot),
            Some(DetailTarget::Stream(ev)) if ev.id == pinned_id_2
        ));

        // Two PageUps bring highlight cleanly back to row 0 and resume LIVE!
        ui.handle_key(KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.stream_table.selected(), Some(expected_page));
        assert!(ui.stream_scroll_locked);
        ui.handle_key(KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.stream_table.selected(), Some(0));
        assert!(!ui.stream_scroll_locked);
        assert!(matches!(
            ui.resolve_detail_target(&snapshot),
            Some(DetailTarget::Stream(ev)) if ev.id == 30_005
        ));

        // Dashboard feed PageDown/PageUp uses measured dashboard_feed_height.
        ui.switch_tab(ActiveTab::Dashboard);
        let _ = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(ui.dashboard_feed_height > 4);
        let dash_page = (ui.dashboard_feed_height - 1) as usize;
        ui.handle_key(KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.dashboard_feed_scroll, dash_page);
        assert!(ui.frozen_dashboard_feed.is_some());
        ui.handle_key(KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.dashboard_feed_scroll, 0);
        assert!(ui.frozen_dashboard_feed.is_none());

        // Detail Modal PageDown/PageUp uses viewport-derived page height.
        ui.switch_tab(ActiveTab::LiveStream);
        ui.show_detail_modal = true;
        ui.detail_scroll = 0;
        let expected_detail_page = ui.detail_page_step();
        assert!(expected_detail_page > 10);
        ui.handle_key(KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.detail_scroll, expected_detail_page);
        ui.handle_key(KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.detail_scroll, 0);
        ui.show_detail_modal = false;
    }

    fn mock_machine_discovery() -> MachineDiscovery {
        use crate::config::DiscoveredGguf;
        MachineDiscovery {
            llama_servers: vec![
                PathBuf::from(r"C:\Tools\llama.cpp\llama-server.exe"),
                PathBuf::from(r"D:\Portable\bin\llama-server.exe"),
            ],
            local_ggufs: vec![
                DiscoveredGguf {
                    path: PathBuf::from(r"D:\Models\Qwen3-4B-Instruct-Q4_K_M.gguf"),
                    size_mb: 2480,
                },
                DiscoveredGguf {
                    path: PathBuf::from(r"D:\Models\Llama-3.2-3B-Q5_K_M.gguf"),
                    size_mb: 2150,
                },
            ],
            cached_hf_models: vec![
                "unsloth/Qwen3-4B-Instruct-2507-GGUF:Q4_K_M".to_string(),
                "bartowski/Qwen2.5-1.5B-Instruct-GGUF:Q4_K_M".to_string(),
            ],
            active_adapters: vec!["Wi-Fi".to_string(), "Ethernet0".to_string()],
            model_download_dir: PathBuf::from(r"C:\Users\Alice\.cache\huggingface\hub"),
        }
    }

    #[test]
    fn settings_tab_renders_cleanly_at_140x40_and_100x30_with_consolas_safe_glyphs_and_8_tabs_visible() {
        let snapshot = mock_snapshot();
        let mut ui = UiState::new();
        let mut initial = PortableSettings::default();
        initial.default_scroll_speed = DefaultScrollSpeed::Fast;
        ui.init_settings(
            initial,
            PathBuf::from(r"C:\NetWatch\netwatch-settings.json"),
            PathBuf::from(r"C:\NetWatch"),
            false,
        );
        assert_eq!(ui.scroll_speed, ScrollSpeed::Fast);
        assert!(!ui.settings_is_dirty());
        assert!(!ui.settings_discovery_done);

        ui.set_machine_discovery(mock_machine_discovery());
        ui.switch_tab(ActiveTab::Settings);
        assert_eq!(ui.active_tab, ActiveTab::Settings);

        for (w, h) in [(140u16, 40u16), (100u16, 30u16)] {
            let rendered = render_to_string(&mut ui, &snapshot, w, h);
            assert!(rendered.contains(" NETWATCH "), "missing header at {w}x{h}");
            assert!(rendered.contains("Configuration Settings"), "missing left pane at {w}x{h}");
            assert!(rendered.contains("Setting Inspector"), "missing inspector at {w}x{h}");
            assert!(rendered.contains("Effective AI Command Preview"), "missing cmd preview at {w}x{h}");
            assert!(rendered.contains("Machine Auto-Discovery"), "missing discovery card at {w}x{h}");
            assert!(rendered.contains("Model Download / Auto-Detect Dir:"), "missing download dir header at {w}x{h}");
            assert!(rendered.contains("huggingface\\hub"), "missing download dir path at {w}x{h}");
            assert!(rendered.contains("[SAVED]"), "missing SAVED pill at {w}x{h}");
            assert!(rendered.contains("[FOUND]"), "missing [FOUND] badge for discovered llama-server at {w}x{h}");
            assert!(rendered.contains("[STANDARD USER]"), "missing standard user badge at {w}x{h}");
            assert!(rendered.contains("[Ctrl+S] Save & Apply"), "missing Save button at {w}x{h}");
            assert!(rendered.contains("[d] Auto-Detect"), "missing Auto-Detect button at {w}x{h}");
            assert!(rendered.contains("[R] Defaults"), "missing Defaults button at {w}x{h}");
            assert!(rendered.contains("[A] Admin Relaunch"), "missing Admin button at {w}x{h}");
            assert!(rendered.contains("[T] Test Alert"), "missing Test Alert button at {w}x{h}");
            assert!(rendered.contains("Qwen3-4B"), "missing discovered gguf name at {w}x{h}");
            assert!(rendered.contains("2480MB"), "missing discovered gguf size at {w}x{h}");
            assert!(rendered.contains("Wi-Fi, Ethernet0"), "missing discovered NICs at {w}x{h}");

            // Zero forbidden non-Consolas glyphs anywhere in Tab [8] Settings!
            for forbidden in ['◈', '▸', '⚠', '┄', '◎', '⚑', '⌘'] {
                assert!(
                    !rendered.contains(forbidden),
                    "found non-Consolas glyph '{forbidden}' in Settings view at {w}x{h}"
                );
            }
        }

        // Verify ALL widths 100..=140 show BOTH `[7] AI Chat ●` and `[8] Settings` / `[8] Set` unclipped!
        let mut busy_snapshot = mock_snapshot();
        busy_snapshot.errors = (0..125).map(|_| snapshot.errors[0].clone()).collect();
        busy_snapshot.origins = (0..110).map(|_| snapshot.origins[0].clone()).collect();
        busy_snapshot.destinations = (0..240).map(|_| snapshot.destinations[0].clone()).collect();
        ui.active_tab = ActiveTab::Dashboard;
        ui.chat_unread = true;
        for w in 100u16..=140u16 {
            let frame_str = render_to_string(&mut ui, &busy_snapshot, w, 30);
            let tab_line = frame_str.lines().nth(1).unwrap_or("");
            assert!(
                tab_line.contains("[7] AI Chat ●"),
                "tab '[7] AI Chat ●' clipped at width {w}: {tab_line}"
            );
            assert!(
                tab_line.contains("[8] Settings") || tab_line.contains("[8] Set"),
                "tab '[8] Settings' clipped at width {w}: {tab_line}"
            );
            assert_eq!(ui.tab_hitboxes.len(), 8);
        }
    }

    #[test]
    fn settings_navigation_toggles_discovery_cycling_inline_edit_and_commands() {
        use crate::config::{AiMode, CaptureModePreference, KvCacheType, ModelSource};
        use crate::ui::settings::{SettingField, SETTING_FIELDS};

        let snapshot = mock_snapshot();
        let mut ui = UiState::new();
        ui.init_settings(
            PortableSettings::default(),
            PathBuf::from(r"C:\NetWatch\netwatch-settings.json"),
            PathBuf::from(r"C:\NetWatch"),
            false,
        );
        ui.set_machine_discovery(mock_machine_discovery());

        // Jump to [8] Settings via '8' and F10
        ui.handle_key(KeyEvent::new(KeyCode::Char('8'), KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.active_tab, ActiveTab::Settings);
        ui.handle_key(KeyEvent::new(KeyCode::Char('1'), KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.active_tab, ActiveTab::Dashboard);
        ui.handle_key(KeyEvent::new(KeyCode::F(10), KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.active_tab, ActiveTab::Settings);

        // F10 also works from Help modal, but NOT while in AI Chat INSERT mode
        ui.show_help_modal = true;
        ui.handle_key(KeyEvent::new(KeyCode::F(10), KeyModifiers::NONE), &snapshot);
        assert!(!ui.show_help_modal);
        assert_eq!(ui.active_tab, ActiveTab::Settings);

        ui.switch_tab(ActiveTab::AiChat);
        assert!(ui.chat_input_focused);
        ui.handle_key(KeyEvent::new(KeyCode::F(10), KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.active_tab, ActiveTab::AiChat); // stayed in AI Chat INSERT
        ui.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), &snapshot);
        ui.handle_key(KeyEvent::new(KeyCode::F(10), KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.active_tab, ActiveTab::Settings); // works from AI Chat NAV

        // Helper to select a specific field by index
        let idx_of = |target: SettingField| -> usize {
            SETTING_FIELDS.iter().position(|&f| f == target).unwrap()
        };

        // 1. Toggle AI Engine Mode (field 0) with Enter & Right
        assert_eq!(ui.settings_selected, idx_of(SettingField::AiMode));
        assert_eq!(ui.settings_draft.ai_mode, AiMode::ManagedLocal);
        ui.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.settings_draft.ai_mode, AiMode::ExternalApi);
        assert!(ui.settings_is_dirty());
        ui.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.settings_draft.ai_mode, AiMode::Disabled);
        ui.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.settings_draft.ai_mode, AiMode::ManagedLocal);

        // 2. Navigate down to llama-server Binary Path (field 1) and cycle discovered binaries
        ui.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.settings_selected, idx_of(SettingField::LlamaServerPath));
        assert!(ui.settings_draft.llama_server_path.is_none());
        ui.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE), &snapshot);
        assert_eq!(
            ui.settings_draft.llama_server_path,
            Some(PathBuf::from(r"C:\Tools\llama.cpp\llama-server.exe"))
        );
        ui.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE), &snapshot);
        assert_eq!(
            ui.settings_draft.llama_server_path,
            Some(PathBuf::from(r"D:\Portable\bin\llama-server.exe"))
        );

        // 3. Cycle Local .gguf Model Path -> auto-updates ModelSource & Display Model Label!
        ui.settings_selected = idx_of(SettingField::ModelPath);
        ui.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE), &snapshot);
        assert_eq!(
            ui.settings_draft.model_path,
            Some(PathBuf::from(r"D:\Models\Qwen3-4B-Instruct-Q4_K_M.gguf"))
        );
        assert_eq!(ui.settings_draft.model_source, ModelSource::LocalGguf);
        assert_eq!(ui.settings_draft.model_label, "Qwen3-4B-Instruct-Q4_K_M");
        let gguf_frame = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(gguf_frame.contains("2480MB"), "missing GGUF size in MB");
        assert!(gguf_frame.contains("[* UNSAVED"), "missing UNSAVED pill");
        assert!(gguf_frame.contains(r"D:\Models\Qwen3-4B-Instruct-Q4_K_M.gguf"));
        let cmd_preview = settings::effective_command_preview(
            &ui.settings_draft,
            &ui.settings_base_dir,
            &ui.settings_discovery,
        );
        assert!(cmd_preview.contains(r"-m D:\Models\Qwen3-4B-Instruct-Q4_K_M.gguf"));

        // 4. Toggle KV Cache, Capture Mode, Reverse DNS, and cycle Interface Filter
        ui.settings_selected = idx_of(SettingField::KvCacheType);
        ui.handle_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.settings_draft.kv_cache_type, KvCacheType::Q4_0);

        ui.settings_selected = idx_of(SettingField::CaptureMode);
        ui.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE), &snapshot);
        assert_eq!(
            ui.settings_draft.capture_mode,
            CaptureModePreference::ConnectionAndMibOnly
        );

        ui.settings_selected = idx_of(SettingField::EnableRdns);
        ui.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE), &snapshot);
        assert!(!ui.settings_draft.enable_rdns);

        ui.settings_selected = idx_of(SettingField::InterfaceFilter);
        ui.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.settings_draft.interface_filter, "Wi-Fi");

        // 5. Inline text editing: typing 'q', '8', 'R', 'F10' must NOT quit, switch tabs, or reset!
        ui.settings_selected = idx_of(SettingField::ModelLabel);
        ui.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE), &snapshot);
        assert!(ui.settings_editing);

        // Ctrl+U clears buffer
        ui.handle_key(
            KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL),
            &snapshot,
        );
        assert!(ui.settings_edit_buf.is_empty());

        for ch in "q8R-Custom".chars() {
            let cmd = ui.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE), &snapshot);
            assert!(
                matches!(cmd, UiCommand::None),
                "typing '{ch}' during inline edit must not emit command"
            );
        }
        assert_eq!(ui.active_tab, ActiveTab::Settings);
        assert_eq!(ui.settings_edit_buf, "q8R-Custom");

        // Render while editing -> zero forbidden glyphs & shows [EDITING]
        let edit_frame = render_to_string(&mut ui, &snapshot, 100, 30);
        assert!(edit_frame.contains("[EDITING]"));
        assert!(edit_frame.contains("q8R-Custom"));
        for forbidden in ['◈', '▸', '⚠', '┄', '◎', '⚑', '⌘'] {
            assert!(!edit_frame.contains(forbidden));
        }

        // Enter commits edit
        ui.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE), &snapshot);
        assert!(!ui.settings_editing);
        assert_eq!(ui.settings_draft.model_label, "q8R-Custom");

        // Esc cancels edit without modifying draft
        ui.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE), &snapshot);
        assert!(ui.settings_editing);
        ui.handle_key(KeyEvent::new(KeyCode::Char('X'), KeyModifiers::SHIFT), &snapshot);
        ui.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), &snapshot);
        assert!(!ui.settings_editing);
        assert_eq!(ui.settings_draft.model_label, "q8R-Custom");

        // Numeric validation rejects invalid numbers with toast and stays in edit mode
        ui.settings_selected = idx_of(SettingField::AiPort);
        ui.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE), &snapshot);
        ui.handle_key(
            KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL),
            &snapshot,
        );
        for ch in "notaport".chars() {
            ui.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE), &snapshot);
        }
        ui.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE), &snapshot);
        assert!(ui.settings_editing);
        assert!(ui
            .toast
            .as_ref()
            .map(|t| t.message.contains("Invalid port"))
            .unwrap_or(false));
        ui.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), &snapshot);
        assert!(!ui.settings_editing);

        // 6. Ctrl+S emits UiCommand::ApplySettings(draft)
        let save_cmd = ui.handle_key(
            KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL),
            &snapshot,
        );
        match save_cmd {
            UiCommand::ApplySettings(ref applied) => {
                assert_eq!(applied.model_label, "q8R-Custom");
                assert_eq!(applied.kv_cache_type, KvCacheType::Q4_0);
                assert!(!applied.enable_rdns);
                assert_eq!(applied.interface_filter, "Wi-Fi");
            }
            other => panic!("expected UiCommand::ApplySettings, got {:?}", other),
        }

        // sync_saved_settings clears dirty flag and syncs scroll_speed
        let mut saved_copy = ui.settings_draft.clone();
        saved_copy.default_scroll_speed = DefaultScrollSpeed::Turbo;
        ui.sync_saved_settings(saved_copy);
        assert!(!ui.settings_is_dirty());
        assert_eq!(ui.scroll_speed, ScrollSpeed::Turbo);

        // 7. Shift+R resets draft to PortableSettings::default() with exact toast; 'u' reverts!
        ui.handle_key(KeyEvent::new(KeyCode::Char('R'), KeyModifiers::SHIFT), &snapshot);
        assert_eq!(ui.settings_draft, PortableSettings::default());
        assert!(ui.settings_is_dirty());
        assert_eq!(
            ui.toast.as_ref().map(|t| t.message.as_str()),
            Some("Reset draft to defaults (press Ctrl+S to save & apply)")
        );

        ui.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE), &snapshot);
        assert!(!ui.settings_is_dirty());
        assert_eq!(ui.settings_draft.model_label, "q8R-Custom");

        // 8. Shift+A emits UiCommand::RelaunchAsAdmin when standard user, toast when admin
        let admin_cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('A'), KeyModifiers::SHIFT), &snapshot);
        assert!(matches!(admin_cmd, UiCommand::RelaunchAsAdmin(_)));

        ui.settings_is_admin = true;
        let already_admin_cmd =
            ui.handle_key(KeyEvent::new(KeyCode::Char('A'), KeyModifiers::SHIFT), &snapshot);
        assert!(matches!(already_admin_cmd, UiCommand::None));
        assert_eq!(
            ui.toast.as_ref().map(|t| t.message.as_str()),
            Some("Already running as Administrator")
        );

        // Verify toast renders, then clear toast to verify unobscured [ADMIN ACTIVE] action button
        let toast_frame = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(toast_frame.contains("Already running as Administrator"));
        ui.toast = None;
        let admin_frame = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(admin_frame.contains("[ADMIN ACTIVE]"));
        assert!(admin_frame.contains("[ADMIN]"));

        // 9. Mouse click on list row & action buttons
        ui.settings_is_admin = false;
        let _ = render_to_string(&mut ui, &snapshot, 140, 40);
        let save_btn = ui.settings_layout.btn_save_apply.expect("save btn hitbox");
        let click_save = ui.handle_mouse(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: save_btn.x + 2,
                row: save_btn.y,
                modifiers: KeyModifiers::NONE,
            },
            &snapshot,
        );
        assert!(matches!(click_save, UiCommand::ApplySettings(_)));

        let admin_btn = ui.settings_layout.btn_admin_relaunch.expect("admin btn hitbox");
        let click_admin = ui.handle_mouse(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: admin_btn.x + 2,
                row: admin_btn.y,
                modifiers: KeyModifiers::NONE,
            },
            &snapshot,
        );
        assert!(matches!(click_admin, UiCommand::RelaunchAsAdmin(_)));

        // PageDown / g / G navigation on Settings list
        ui.handle_key(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.settings_selected, 0);
        ui.handle_key(KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE), &snapshot);
        assert!(ui.settings_selected > 5);
        ui.handle_key(KeyEvent::new(KeyCode::Char('G'), KeyModifiers::SHIFT), &snapshot);
        assert_eq!(ui.settings_selected, SETTING_FIELDS.len() - 1);

        // API key displays masked ******** and GPU/CTX presets cycle cleanly
        ui.settings_selected = idx_of(SettingField::AiApiKey);
        ui.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE), &snapshot);
        for ch in "sk-secret-token-123".chars() {
            ui.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE), &snapshot);
        }
        ui.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE), &snapshot);
        assert_eq!(
            ui.settings_draft.ai_api_key.as_deref(),
            Some("sk-secret-token-123")
        );
        let masked_frame = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(masked_frame.contains("********"));
        assert!(!masked_frame.contains("sk-secret-token-123"));

        ui.settings_selected = idx_of(SettingField::GpuLayers);
        ui.settings_draft.gpu_layers = 99;
        ui.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.settings_draft.gpu_layers, 0);
        ui.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.settings_draft.gpu_layers, 12);

        ui.settings_selected = idx_of(SettingField::AiCtx);
        ui.settings_draft.ai_ctx = 8192;
        ui.handle_key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.settings_draft.ai_ctx, 16384);
        ui.handle_key(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.settings_draft.ai_ctx, 8192);

        // Help modal shows updated 1 - 8 and [8] Settings at both 140x40 and 100x30
        for (w, h) in [(140u16, 40u16), (100u16, 30u16)] {
            ui.show_help_modal = true;
            let help = render_to_string(&mut ui, &snapshot, w, h);
            assert!(help.contains("1 - 8"), "missing 1 - 8 in help at {w}x{h}");
            assert!(help.contains("[8] Settings"), "missing [8] Settings in help at {w}x{h}");
            assert!(help.contains("F10"), "missing F10 in help at {w}x{h}");
            ui.show_help_modal = false;
        }
    }

    fn find_substring_cell(
        buf: &ratatui::buffer::Buffer,
        needle: &str,
    ) -> Option<(u16, u16)> {
        let area = buf.area;
        for y in area.y..area.y.saturating_add(area.height) {
            let mut row_chars: Vec<(u16, char)> = Vec::new();
            for x in area.x..area.x.saturating_add(area.width) {
                let sym = buf[(x, y)].symbol();
                for ch in sym.chars() {
                    row_chars.push((x, ch));
                }
            }
            let row_str: String = row_chars.iter().map(|(_, c)| *c).collect();
            if let Some(byte_pos) = row_str.find(needle) {
                let char_pos = row_str[..byte_pos].chars().count();
                if let Some(&(x, _)) = row_chars.get(char_pos) {
                    return Some((x, y));
                }
            }
        }
        None
    }

    fn assert_solid_title_bg(buf: &ratatui::buffer::Buffer, title: &str, context: &str) {
        use ratatui::style::Color;
        let (x, y) = find_substring_cell(buf, title)
            .unwrap_or_else(|| panic!("title '{title}' not found in {context}"));
        let bg = buf[(x, y)].bg;
        assert!(
            bg != theme::BG_APP && bg != theme::BG_SURFACE && bg != Color::Reset,
            "title '{title}' in {context} expected solid title chip bg, got {:?}",
            bg
        );
    }

    #[test]
    fn solid_title_backgrounds_across_dashboard_queue_chat_and_settings() {
        let snapshot = mock_snapshot();
        let mut ui = UiState::new();
        ui.set_machine_discovery(mock_machine_discovery());

        // 1. Dashboard containers
        ui.active_tab = ActiveTab::Dashboard;
        let dash_buf = render_to_buffer(&mut ui, &snapshot, 140, 40);
        for title in [
            "Traffic Volume (Session)",
            "Review Queue",
            "Error Telemetry",
            "Autonomous AI",
            "Throughput Sparklines (Last 60s)",
            "Protocol Mix",
            "Trust Posture",
            "Priority Threat & Unverified Queue",
            "Recent Errors & AI Activity Feed",
        ] {
            assert_solid_title_bg(&dash_buf, title, "Dashboard");
        }

        // 2. Threat Queue containers
        ui.switch_tab(ActiveTab::ThreatQueue);
        let queue_buf = render_to_buffer(&mut ui, &snapshot, 140, 40);
        for title in ["Threat & Verification Queue", "Live Triage Inspector"] {
            assert_solid_title_bg(&queue_buf, title, "ThreatQueue");
        }

        // 3. AI Chat containers
        ui.switch_tab(ActiveTab::AiChat);
        let chat_buf = render_to_buffer(&mut ui, &snapshot, 140, 40);
        for title in [
            "NetWatch Analyst Chat",
            "Ask NetWatch",
            "Live Context Sent",
            "Priority Queue",
            "Top Errors",
            "Quick Controls",
        ] {
            assert_solid_title_bg(&chat_buf, title, "AiChat");
        }

        // 4. Settings containers
        ui.switch_tab(ActiveTab::Settings);
        let set_buf = render_to_buffer(&mut ui, &snapshot, 140, 40);
        for title in [
            "Configuration Settings",
            "Setting Inspector",
            "Effective AI Command Preview",
            "Machine Auto-Discovery",
            "Actions",
        ] {
            assert_solid_title_bg(&set_buf, title, "Settings");
        }
    }

    #[test]
    fn downloading_state_and_model_download_dir_render_at_140x40_and_100x30() {
        let mut snapshot = mock_snapshot();
        snapshot.ai_status.state = AiEngineState::Downloading;
        snapshot.ai_status.status_detail = Some("Downloading 42% (1.0/2.4 GB)".to_string());
        snapshot.ai_status.model_cache_dir =
            Some(r"C:\Users\Tester\.cache\huggingface\hub".to_string());

        let mut ui = UiState::new();
        ui.set_machine_discovery(mock_machine_discovery());

        for (w, h) in [(140u16, 40u16), (100u16, 30u16)] {
            // Dashboard header + KPI #4
            ui.active_tab = ActiveTab::Dashboard;
            let dash = render_to_string(&mut ui, &snapshot, w, h);
            let header_line = dash.lines().next().unwrap_or("");
            assert!(
                header_line.contains("DOWNLOADING") && header_line.contains("42%"),
                "missing header DOWNLOADING 42% pill at {w}x{h}: {header_line}"
            );
            assert!(dash.contains("Dir:"), "missing KPI #4 Dir line at {w}x{h}");
            assert!(
                dash.contains("huggingface\\hub"),
                "missing cache dir tail in KPI #4 at {w}x{h}"
            );

            // Chat header pill + welcome download banner
            ui.switch_tab(ActiveTab::AiChat);
            let chat_str = render_to_string(&mut ui, &snapshot, w, h);
            assert!(
                chat_str.contains("DOWNLOADING MODEL"),
                "missing Chat DOWNLOADING MODEL banner at {w}x{h}"
            );
            assert!(
                chat_str.contains("42%"),
                "missing Chat download percentage at {w}x{h}"
            );
            assert!(
                chat_str.contains("huggingface\\hub"),
                "missing Chat download folder at {w}x{h}"
            );
            for forbidden in ['◈', '▸', '⚠', '┄', '◎', '⚑', '⌘'] {
                assert!(!chat_str.contains(forbidden));
            }

            // Settings Machine Auto-Discovery card
            ui.switch_tab(ActiveTab::Settings);
            let set_str = render_to_string(&mut ui, &snapshot, w, h);
            assert!(
                set_str.contains("Model Download / Auto-Detect Dir:"),
                "missing download dir heading in Settings at {w}x{h}"
            );
            assert!(
                set_str.contains("huggingface\\hub"),
                "missing download dir path in Settings at {w}x{h}"
            );
            assert!(
                set_str.contains("Auto-Detect [d]"),
                "missing Auto-Detect [d] note in Settings at {w}x{h}"
            );
            if w >= 140 {
                assert!(
                    set_str.contains("Same folder scanned first by Auto-Detect [d]"),
                    "missing full Auto-Detect note at {w}x{h}"
                );
            }
            for forbidden in ['◈', '▸', '⚠', '┄', '◎', '⚑', '⌘'] {
                assert!(!set_str.contains(forbidden));
            }
        }
    }

    #[test]
    fn traffic_volume_session_context_and_sparklines_last_60s() {
        let mut snapshot = mock_snapshot();
        snapshot.started_at = Utc::now() - chrono::Duration::seconds(728); // 12m 08s ago
        let mut ui = UiState::new();
        ui.active_tab = ActiveTab::Dashboard;

        for (w, h) in [(140u16, 40u16), (100u16, 30u16)] {
            let rendered = render_to_string(&mut ui, &snapshot, w, h);
            assert!(
                rendered.contains("Traffic Volume (Session)"),
                "missing session KPI title at {w}x{h}"
            );
            assert!(rendered.contains("Since "), "missing Since timestamp at {w}x{h}");
            assert!(rendered.contains("Up 12m"), "missing Up 12m duration at {w}x{h}");
            assert!(rendered.contains("NIC   "), "missing 4th NIC body line at {w}x{h}");
            assert!(
                rendered.contains("Throughput Sparklines (Last 60s)"),
                "missing Last 60s sparklines title at {w}x{h}"
            );
        }
    }

    #[test]
    fn threat_alert_banner_beep_inspect_ack_and_settings_preview() {
        use crate::ui::settings::{SettingField, SETTING_FIELDS};

        assert_eq!(SETTING_FIELDS.len(), 36);

        // 1. Clean snapshot (no threats) -> no banner, no beep
        let mut clean = mock_snapshot();
        clean.queue.retain(|q| q.verdict != TrustVerdict::Threat);
        clean.verdict_counts.threat = 0;

        let mut ui = UiState::new();
        ui.set_machine_discovery(mock_machine_discovery());
        ui.sync_threat_alerts(&clean);
        assert!(ui.active_threat_alert.is_none());
        assert!(!ui.take_pending_alert_beep());
        let clean_str = render_to_string(&mut ui, &clean, 140, 40);
        assert!(!clean_str.contains("THREAT ALERT"));
        assert!(!clean_str.contains("! THREAT:"));

        // 2. Introduce Threat #1 -> triggers banner + one-shot beep across all tabs!
        let mut snapshot = mock_snapshot();
        for (w, h) in [(140u16, 40u16), (100u16, 30u16)] {
            ui.active_tab = ActiveTab::Dashboard;
            let buf = render_to_buffer(&mut ui, &snapshot, w, h);
            assert!(ui.active_threat_alert.is_some());
            if w == 140 {
                assert!(ui.take_pending_alert_beep());
                assert!(!ui.take_pending_alert_beep());
            }
            let (ax, ay) = find_substring_cell(&buf, "THREAT ALERT")
                .expect("expected crimson threat alert strip");
            assert_eq!(ay, 3, "threat alert strip should sit directly under 3-line header");
            assert_eq!(
                buf[(ax + 16, ay)].bg,
                theme::BG_TITLE_ALERT,
                "expected vivid crimson BG_TITLE_ALERT on threat strip"
            );
        }

        // Verify banner persists across Settings & Chat without forbidden glyphs
        for tab in [ActiveTab::Settings, ActiveTab::AiChat] {
            ui.switch_tab(tab);
            let s = render_to_string(&mut ui, &snapshot, 100, 30);
            assert!(s.contains("! THREAT ALERT !"), "missing alert strip on {:?}", tab);
            assert!(s.contains("! THREAT: 1"), "missing header threat badge on {:?}", tab);
            for forbidden in ['◈', '▸', '⚠', '┄', '◎', '⚑', '⌘'] {
                assert!(!s.contains(forbidden));
            }
        }

        // 3. Pressing Esc (outside Chat INSERT) acknowledges banner; same Threat ID doesn't re-trigger
        ui.switch_tab(ActiveTab::Dashboard);
        ui.handle_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE), &snapshot);
        assert!(ui.active_threat_alert.is_none());
        ui.sync_threat_alerts(&snapshot);
        assert!(ui.active_threat_alert.is_none());
        assert!(!ui.take_pending_alert_beep());

        // 4. Brand-new Threat #42 re-triggers banner & beep; pressing '!' inspects Threat #42 in Detail Modal!
        let mut threat42 = snapshot.queue[0].clone();
        threat42.id = 42;
        threat42.risk_score = 98;
        threat42.hostname = Some("new-c2-42.invalid".to_string());
        snapshot.queue.push(threat42);
        snapshot.verdict_counts.threat = 2;

        ui.sync_threat_alerts(&snapshot);
        assert_eq!(
            ui.active_threat_alert.as_ref().and_then(|b| b.queue_id),
            Some(42)
        );
        assert!(ui.take_pending_alert_beep());

        ui.handle_key(KeyEvent::new(KeyCode::Char('!'), KeyModifiers::SHIFT), &snapshot);
        assert!(ui.active_threat_alert.is_none());
        assert_eq!(ui.active_tab, ActiveTab::ThreatQueue);
        assert!(ui.show_detail_modal);
        assert_eq!(ui.selected_queue_item(&snapshot).map(|q| q.id), Some(42));
        ui.show_detail_modal = false;

        // 5. Settings AlertSoundOnThreat toggle + [T] Preview Alert + [!] dismiss preview!
        ui.switch_tab(ActiveTab::Settings);
        let sound_idx = SETTING_FIELDS
            .iter()
            .position(|&f| f == SettingField::AlertSoundOnThreat)
            .expect("AlertSoundOnThreat field must exist");
        ui.settings_selected = sound_idx;
        assert!(ui.settings_draft.alert_sound_on_threat);
        ui.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE), &snapshot);
        assert!(!ui.settings_draft.alert_sound_on_threat);

        ui.handle_key(KeyEvent::new(KeyCode::Char('T'), KeyModifiers::SHIFT), &snapshot);
        assert!(ui
            .active_threat_alert
            .as_ref()
            .map(|b| b.is_preview)
            .unwrap_or(false));
        assert!(ui.take_pending_alert_beep());

        let preview_frame = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(preview_frame.contains("! THREAT ALERT (PREVIEW) !"));

        ui.handle_key(KeyEvent::new(KeyCode::Char('!'), KeyModifiers::SHIFT), &snapshot);
        assert!(ui.active_threat_alert.is_none());
        assert_eq!(
            ui.toast.as_ref().map(|t| t.message.as_str()),
            Some("Dismissed preview alert")
        );

        // Clicking [T] Test Alert button in Settings also triggers preview
        let _ = render_to_string(&mut ui, &snapshot, 140, 40);
        let test_btn = ui
            .settings_layout
            .btn_test_alert
            .expect("expected btn_test_alert hitbox");
        ui.handle_mouse(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: test_btn.x + 1,
                row: test_btn.y,
                modifiers: KeyModifiers::NONE,
            },
            &snapshot,
        );
        assert!(ui
            .active_threat_alert
            .as_ref()
            .map(|b| b.is_preview)
            .unwrap_or(false));
        assert!(ui.take_pending_alert_beep());
    }

    #[test]
    fn chat_attachments_docked_strip_title_badge_transcript_and_detach() {
        let snapshot = mock_snapshot();
        let mut ui = UiState::new();

        // Attach Live Stream #9001 via 'm'
        ui.switch_tab(ActiveTab::LiveStream);
        ui.handle_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.active_tab, ActiveTab::AiChat);
        let ctx = ui
            .chat_focused_context
            .as_deref()
            .expect("expected stream context attached");
        assert!(ctx.contains("Stream #9001"));
        assert!(ctx.contains("api.github.com"));
        assert!(ctx.contains("PID 3321"));
        assert!(ctx.contains("git.exe"));
        assert!(ctx.contains("Ethernet0"));
        assert!(ctx.contains("TLS 1.3 SNI verified"));

        // Verify docked attachment strip directly above input box at 140x40, 100x30, and narrow 84x28!
        for (w, h) in [(140u16, 40u16), (100u16, 30u16), (84u16, 28u16)] {
            let rendered = render_to_string(&mut ui, &snapshot, w, h);
            assert!(
                rendered.contains(" ATTACHED "),
                "missing docked ATTACHED strip at {w}x{h}"
            );
            assert!(
                rendered.contains("@ 1 ATTACHED"),
                "missing @ 1 ATTACHED badge on Ask NetWatch input at {w}x{h}"
            );
            assert!(
                rendered.contains("[Ctrl+X]"),
                "missing [Ctrl+X] detach hint at {w}x{h}"
            );
            assert!(
                rendered.contains("[7] AI Chat @"),
                "missing [7] AI Chat @ tab indicator at {w}x{h}"
            );
            let detach_rect = ui
                .chat_layout
                .detach_context_area
                .expect("expected docked strip rect");
            assert_eq!(
                detach_rect.y + detach_rect.height,
                ui.chat_layout.input_area.y,
                "docked attachment strip must sit directly above input box at {w}x{h}"
            );
            for forbidden in ['◈', '▸', '⚠', '┄', '◎', '⚑', '⌘'] {
                assert!(!rendered.contains(forbidden));
            }
        }

        // Send a prompt -> user message stores attached_item & transcript renders @ ATTACHED pill
        for ch in "Is this git session safe?".chars() {
            ui.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE), &snapshot);
        }
        let send1 = ui.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE), &snapshot);
        assert!(matches!(
            send1,
            UiCommand::SendChat {
                focused_summary: Some(ref s),
                ..
            } if s.contains("Stream #9001")
        ));
        assert!(ui
            .chat_messages
            .last()
            .and_then(|m| m.attached_item.as_deref())
            .map(|s| s.contains("Stream #9001"))
            .unwrap_or(false));

        let sent_frame = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(
            sent_frame.contains("@ ATTACHED"),
            "missing sent-attachment pill in transcript"
        );
        assert!(sent_frame.contains("Is this git session safe?"));

        // Assistant replies, then user sends follow-up -> history preserves [Attached: ...]
        ui.on_chat_response(AiChatResponse {
            request_id: 1,
            reply: Ok("Yes, verified GitHub HTTPS session.".to_string()),
            latency_ms: 210,
            model_name: "Qwen3-4B".to_string(),
            tools_used: Vec::new(),
        });
        for ch in "What about its PID?".chars() {
            ui.handle_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE), &snapshot);
        }
        let send2 = ui.handle_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE), &snapshot);
        match send2 {
            UiCommand::SendChat { history, .. } => {
                assert_eq!(history.len(), 2);
                assert!(
                    history[0].1.contains("[Attached:") && history[0].1.contains("Stream #9001"),
                    "history must preserve prior attachment context: {:?}",
                    history[0]
                );
            }
            other => panic!("expected SendChat, got {:?}", other),
        }

        // Ctrl+X detaches cleanly -> docked strip & @ 1 ATTACHED disappear, quiet hint appears!
        ui.chat_in_flight = false;
        ui.handle_key(
            KeyEvent::new(KeyCode::Char('x'), KeyModifiers::CONTROL),
            &snapshot,
        );
        assert!(ui.chat_focused_context.is_none());
        let detached_frame = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(!detached_frame.contains("@ 1 ATTACHED"));
        assert!(detached_frame.contains("No attachment ([m] on Tabs 2-6)"));
        assert!(ui.chat_layout.detach_context_area.is_none());
    }

    #[test]
    fn all_tabs_and_modals_are_100_percent_consolas_safe_zero_tofu_icons() {
        let snapshot = mock_snapshot();
        let empty = AppSnapshot::default();
        const FORBIDDEN: [char; 14] = [
            '◆', '⚑', '⚠', '✦', '⚡', '▤', '◈', '◉', '◎', '✓', '✕', '⏳', '⏸', '⌘',
        ];

        for (w, h) in [(140u16, 40u16), (100u16, 30u16)] {
            let mut ui = UiState::new();
            ui.set_machine_discovery(MachineDiscovery::default());
            ui.set_toast("Saved settings cleanly");

            for tab in ActiveTab::ALL {
                ui.switch_tab(tab);
                let frame_str = render_to_string(&mut ui, &snapshot, w, h);
                for ch in FORBIDDEN {
                    assert!(
                        !frame_str.contains(ch),
                        "found non-Consolas glyph '{ch}' (U+{:04X}) on tab {:?} at {w}x{h}",
                        ch as u32,
                        tab
                    );
                }

                // Also check empty states & paused stream state!
                let empty_str = render_to_string(&mut ui, &empty, w, h);
                for ch in FORBIDDEN {
                    assert!(
                        !empty_str.contains(ch),
                        "found non-Consolas glyph '{ch}' (U+{:04X}) on empty tab {:?} at {w}x{h}",
                        ch as u32,
                        tab
                    );
                }
            }

            // Live Stream paused state
            ui.switch_tab(ActiveTab::LiveStream);
            ui.handle_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE), &snapshot);
            let paused_str = render_to_string(&mut ui, &snapshot, w, h);
            for ch in FORBIDDEN {
                assert!(
                    !paused_str.contains(ch),
                    "found non-Consolas glyph '{ch}' on paused LiveStream at {w}x{h}"
                );
            }

            // Detail modal across Queue, Origins, Errors, LiveStream + Help modal + Search overlay
            for tab in [
                ActiveTab::ThreatQueue,
                ActiveTab::Origins,
                ActiveTab::Errors,
                ActiveTab::LiveStream,
            ] {
                ui.switch_tab(tab);
                ui.show_detail_modal = true;
                let modal_str = render_to_string(&mut ui, &snapshot, w, h);
                for ch in FORBIDDEN {
                    assert!(
                        !modal_str.contains(ch),
                        "found non-Consolas glyph '{ch}' in Detail Modal ({:?}) at {w}x{h}",
                        tab
                    );
                }
                ui.show_detail_modal = false;
            }

            ui.show_help_modal = true;
            let help_str = render_to_string(&mut ui, &snapshot, w, h);
            for ch in FORBIDDEN {
                assert!(
                    !help_str.contains(ch),
                    "found non-Consolas glyph '{ch}' in Help Modal at {w}x{h}"
                );
            }
            ui.show_help_modal = false;
        }
    }

    #[test]
    fn dashboard_activity_and_ai_feed_attribution_lanes_and_filter() {
        let mut snapshot = mock_snapshot();
        // Add a redundant "ERROR" activity echo to verify duplicate suppression when structured errors exist.
        snapshot.activity_log.push(ActivityEntry {
            timestamp: Utc::now(),
            severity: Severity::Medium,
            source: "ERROR".to_string(),
            message: "Duplicate mirrored error echo".to_string(),
        });

        let feed = dashboard::build_dashboard_feed(&snapshot);
        assert!(
            !feed.iter().any(|r| r.message.contains("Duplicate mirrored error echo")),
            "duplicate ERROR activity echo should be suppressed when structured errors exist"
        );
        assert!(feed.iter().any(|r| r.category == dashboard::FeedCategory::Ai));
        assert!(feed.iter().any(|r| r.category == dashboard::FeedCategory::Error));
        assert!(feed.iter().any(|r| r.category == dashboard::FeedCategory::Activity));

        let mut ui = UiState::new();
        ui.switch_tab(ActiveTab::Dashboard);
        let all_frame = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(all_frame.contains("[f]  ALL "));
        assert!(all_frame.contains(" AI 1 "));
        assert!(all_frame.contains(" ERR 3 "));
        assert!(all_frame.contains(" ACT 1 "));
        assert!(all_frame.contains(" AI  "));
        assert!(all_frame.contains(" ERR "));
        assert!(all_frame.contains(" ACT "));
        assert!(all_frame.contains("TRIAGE"));
        assert!(all_frame.contains("CAPTURE"));

        // Press 'f' -> AI ONLY lane isolates AI logs from Capture & Errors!
        ui.handle_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.dashboard_feed_filter, dashboard::DashboardFeedFilter::AiOnly);
        let ai_frame = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(ai_frame.contains("Marked #1 185.220.101.14:4444"));
        assert!(!ai_frame.contains("Elevated SIO_RCVALL raw packet"));

        // Press 'f' -> ERRORS lane
        ui.handle_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.dashboard_feed_filter, dashboard::DashboardFeedFilter::ErrorsOnly);
        let err_frame = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(err_frame.contains("Rapid SYN fan-out"));
        assert!(!err_frame.contains("Marked #1 185.220.101.14:4444"));

        // Press 'f' -> ACTIVITY lane
        ui.handle_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.dashboard_feed_filter, dashboard::DashboardFeedFilter::ActivityOnly);
        let act_frame = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(act_frame.contains("Elevated SIO_RCVALL"));
        assert!(!act_frame.contains("Rapid SYN fan-out"));

        // Press 'f' -> cycles cleanly back to ALL
        ui.handle_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE), &snapshot);
        assert_eq!(ui.dashboard_feed_filter, dashboard::DashboardFeedFilter::All);
    }

    #[test]
    fn cohesive_distinction_live_stream_dark_surface_and_chat_message_cards() {
        let mut snapshot = mock_snapshot();
        // Add an inbound RST stream event alongside the outbound TLS event so toolbar breakdown & RST chip render.
        let mut inbound_rst = snapshot.live_stream[0].clone();
        inbound_rst.id = 9002;
        inbound_rst.direction = Direction::Inbound;
        inbound_rst.protocol = Protocol::Tcp;
        inbound_rst.tcp_flags = Some("RST".to_string());
        inbound_rst.tcp_state = None;
        inbound_rst.bytes = 150 * 1024;
        inbound_rst.hostname = Some("scanner.example.net".to_string());
        inbound_rst.note = Some("Flagged unsolicited TCP reset".to_string());
        snapshot.live_stream.push(inbound_rst);

        let expected_in = snapshot
            .live_stream
            .iter()
            .filter(|e| e.direction == Direction::Inbound)
            .count();
        let expected_out = snapshot
            .live_stream
            .iter()
            .filter(|e| e.direction == Direction::Outbound)
            .count();

        let mut ui = UiState::new();
        ui.switch_tab(ActiveTab::LiveStream);
        let stream_buf = render_to_buffer(&mut ui, &snapshot, 140, 40);

        // Toolbar renders IN / OUT / RST breakdown chips
        let (in_x, in_y) = find_substring_cell(&stream_buf, &format!(" IN {} ", expected_in))
            .expect("expected Live Stream toolbar IN counter chip");
        assert_eq!(stream_buf[(in_x + 1, in_y)].bg, theme::CYAN_BG);
        let (out_x, out_y) = find_substring_cell(&stream_buf, &format!(" OUT {} ", expected_out))
            .expect("expected Live Stream toolbar OUT counter chip");
        assert_eq!(stream_buf[(out_x + 1, out_y)].bg, theme::EMERALD_BG);
        let (rst_x, rst_y) = find_substring_cell(&stream_buf, " RST 1 ")
            .expect("expected Live Stream toolbar RST counter chip");
        assert_eq!(stream_buf[(rst_x + 1, rst_y)].bg, theme::BG_TITLE_ALERT);

        // Table rows render solid direction pill & elevated header band on deepened midnight-blue surface
        let (hdr_x, hdr_y) = find_substring_cell(&stream_buf, "Origin -> Destination")
            .expect("expected Live Stream table header");
        assert_eq!(stream_buf[(hdr_x, hdr_y)].bg, theme::BG_TITLE_MUTED);
        let (dir_x, dir_y) = find_substring_cell(&stream_buf, "<- IN ")
            .expect("expected inbound direction pill in Live Stream");
        assert_eq!(stream_buf[(dir_x + 1, dir_y)].bg, theme::CYAN_BG);

        // Chat tab renders unmistakably distinct role card backgrounds separated by dark BG_SURFACE gutters
        ui.switch_tab(ActiveTab::AiChat);
        ui.chat_messages = vec![
            ChatMessage {
                id: 1,
                role: ChatRole::User,
                content: "Check the inbound TCP reset on scanner.example.net".to_string(),
                timestamp: Utc::now(),
                latency_ms: None,
                model_name: None,
                tools_used: Vec::new(),
                attached_item: None,
            },
            ChatMessage {
                id: 2,
                role: ChatRole::Assistant,
                content: "- Confirmed unsolicited RST from 185.220.101.14\n- Process git.exe is clean".to_string(),
                timestamp: Utc::now(),
                latency_ms: Some(420),
                model_name: Some("Qwen3-4B".to_string()),
                tools_used: vec!["query_live_stream".to_string()],
                attached_item: None,
            },
            ChatMessage {
                id: 3,
                role: ChatRole::System,
                content: "Context refreshed from live catalog.".to_string(),
                timestamp: Utc::now(),
                latency_ms: None,
                model_name: None,
                tools_used: Vec::new(),
                attached_item: None,
            },
        ];

        let chat_buf = render_to_buffer(&mut ui, &snapshot, 140, 40);
        let (u_x, u_y) = find_substring_cell(&chat_buf, "Check the inbound TCP reset")
            .expect("expected user chat card body");
        let (a_x, a_y) = find_substring_cell(&chat_buf, "Confirmed unsolicited RST")
            .expect("expected assistant chat card body");
        let (s_x, s_y) = find_substring_cell(&chat_buf, "Context refreshed from live catalog.")
            .expect("expected system chat card body");

        assert_eq!(chat_buf[(u_x, u_y)].bg, theme::BG_CHAT_USER);
        assert_eq!(chat_buf[(a_x, a_y)].bg, theme::BG_CHAT_ASSISTANT);
        assert_eq!(chat_buf[(s_x, s_y)].bg, theme::BG_CHAT_SYSTEM);
        assert_ne!(theme::BG_CHAT_USER, theme::BG_CHAT_ASSISTANT);
        assert_ne!(theme::BG_CHAT_ASSISTANT, theme::BG_SURFACE);

        // Breathing gutter row immediately above the Assistant header card uses dark BG_SURFACE
        let (_, ah_y) = find_substring_cell(&chat_buf, " * NETWATCH ")
            .expect("expected NETWATCH assistant badge");
        assert!(ah_y > u_y + 1, "expected blank gutter row between user and assistant cards");
        assert_eq!(chat_buf[(u_x, ah_y - 1)].bg, theme::BG_SURFACE);
    }

    #[test]
    fn reversible_queue_filters_toggles_and_mcp_settings_panel() {
        let mut snapshot = mock_snapshot();
        // Add a Dismissed threat and a User-Verified item to verify visibility & dynamic toggle hints
        let mut dism = snapshot.queue[0].clone();
        dism.id = 10;
        dism.verdict = TrustVerdict::Dismissed;
        dism.prior_verdict = Some(TrustVerdict::Threat);
        dism.prior_risk_score = Some(92);
        dism.hostname = Some("dismissed-c2.invalid".to_string());
        snapshot.queue.push(dism);
        snapshot.verdict_counts.dismissed = 1;

        let mut ui = UiState::new();
        ui.set_machine_discovery(mock_machine_discovery());

        // 1. Dashboard shows dismissed threat count and row cleanly + MCP:11436 header badge
        ui.switch_tab(ActiveTab::Dashboard);
        let dash = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(dash.contains("MCP:11436"), "expected MCP:11436 header pill");
        assert!(dash.contains("1 dism"), "expected dismissed count in Dashboard priority queue title");
        assert!(dash.contains("DISMISS"), "expected dismissed threat visible in Dashboard priority queue");

        // 2. Threat Queue filter cycles through Dismissed and Verified cleanly
        ui.switch_tab(ActiveTab::ThreatQueue);
        let q_all = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(q_all.contains("Dismissed"));
        assert!(q_all.contains("Verified"));
        assert!(q_all.contains("DISMISS"), "expected dismissed row visible in Threat Queue All view");
        assert!(q_all.contains("#10"), "expected dismissed queue item #10 visible in All view");

        ui.queue_filter = QueueFilter::Dismissed;
        let q_dism = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(q_dism.contains("dismissed-c2.invalid"));
        assert!(q_dism.contains("[d] Restore"), "expected dynamic [d] Restore toggle hint on dismissed item");
        assert!(q_dism.contains("[u] Revert"), "expected [u] Revert hint on marked item");

        // Pressing 'u' dispatches RevertQueueItem(10)
        let rev_cmd = ui.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(rev_cmd, UiCommand::Action(UserAction::RevertQueueItem(10))));

        // Pressing 'v'/'f'/'u' on Origins dispatches Endpoint reversible actions
        ui.switch_tab(ActiveTab::Origins);
        let ov = ui.handle_key(KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(ov, UiCommand::Action(UserAction::ToggleEndpointVerify(_))));
        let of = ui.handle_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(of, UiCommand::Action(UserAction::ToggleEndpointFlag(_))));
        let ou = ui.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE), &snapshot);
        assert!(matches!(ou, UiCommand::Action(UserAction::RevertEndpointMarking(_))));

        // 3. Settings Tab Section 5 (Local MCP Server) renders connection details & stdio bridge command
        use crate::ui::settings::{SettingField, SETTING_FIELDS};
        ui.switch_tab(ActiveTab::Settings);
        ui.settings_selected = SETTING_FIELDS
            .iter()
            .position(|&f| f == SettingField::McpEnabled)
            .expect("McpEnabled field must exist");
        let set_frame = render_to_string(&mut ui, &snapshot, 140, 40);
        assert!(set_frame.contains("5. Local MCP Server"));
        assert!(set_frame.contains("MCP Harness Connection"));
        assert!(set_frame.contains("http://127.0.0.1:11436/mcp"));
        assert!(set_frame.contains("NetWatch.exe --mcp-stdio"));
    }
}
