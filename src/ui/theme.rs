use chrono::{DateTime, Local, Utc};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Padding, Row};

use crate::types::{
    AiEngineState, CaptureMode, Direction, IpScope, Protocol, Severity, TrustVerdict,
};

// ---------------------------------------------------------------------------
// Deep Midnight-Blue Cyber-Ops Palette (4-Tier Importance Contrast Hierarchy)
// ---------------------------------------------------------------------------

// Tier 0: Deeper midnight-blue surfaces (rich obsidian-navy foundation)
pub const BG_APP: Color = Color::Rgb(2, 4, 12);
pub const BG_HEADER: Color = Color::Rgb(3, 8, 20);
pub const BG_SURFACE: Color = Color::Rgb(4, 9, 22);
pub const BG_SURFACE_ALT: Color = Color::Rgb(8, 16, 36);
pub const BG_SELECTED: Color = Color::Rgb(16, 46, 90);
pub const BG_MODAL: Color = Color::Rgb(4, 9, 22);
pub const BG_CHIP: Color = Color::Rgb(11, 22, 44);

// Dedicated distinct role card surfaces for Chat transcript turn separation
pub const BG_CHAT_USER: Color = Color::Rgb(10, 30, 62);
pub const BG_CHAT_ASSISTANT: Color = Color::Rgb(6, 24, 30);
pub const BG_CHAT_SYSTEM: Color = Color::Rgb(36, 22, 8);

// Solid-color container title chip backgrounds (scaled by panel importance)
pub const BG_TITLE_PRIMARY: Color = Color::Rgb(18, 46, 88);
pub const BG_TITLE_FOCUS: Color = Color::Rgb(12, 92, 128);
pub const BG_TITLE_ALERT: Color = Color::Rgb(165, 22, 34);
pub const BG_TITLE_WARN: Color = Color::Rgb(146, 68, 12);
pub const BG_TITLE_SUCCESS: Color = Color::Rgb(14, 88, 50);
pub const BG_TITLE_MUTED: Color = Color::Rgb(13, 28, 54);

// Borders: low-contrast unfocused chrome vs vivid active/alert borders
pub const BORDER_DIM: Color = Color::Rgb(20, 38, 68);
pub const BORDER_FOCUS: Color = Color::Rgb(56, 189, 248);
pub const BORDER_ACCENT: Color = Color::Rgb(129, 140, 248);

// Text luminance tiers:
//   TEXT_BRIGHT    -> highest-importance KPIs, active titles, critical alerts, selected row
//   TEXT_PRIMARY   -> primary operational data (IPs, hostnames, verdicts, flows)
//   TEXT_SECONDARY -> secondary labels & descriptions (receded cleanly)
//   TEXT_MUTED     -> low-importance timestamps, IDs, zero counts, subtle dividers
pub const TEXT_BRIGHT: Color = Color::Rgb(248, 251, 255);
pub const TEXT_PRIMARY: Color = Color::Rgb(222, 234, 252);
pub const TEXT_SECONDARY: Color = Color::Rgb(122, 144, 178);
pub const TEXT_MUTED: Color = Color::Rgb(66, 86, 120);

pub const CYAN: Color = Color::Rgb(48, 184, 248);
pub const CYAN_BRIGHT: Color = Color::Rgb(116, 222, 255);
pub const CYAN_BG: Color = Color::Rgb(10, 42, 68);

pub const EMERALD: Color = Color::Rgb(44, 212, 114);
pub const EMERALD_BG: Color = Color::Rgb(10, 46, 28);

pub const AMBER: Color = Color::Rgb(252, 190, 28);
pub const AMBER_BG: Color = Color::Rgb(70, 44, 8);

pub const ORANGE: Color = Color::Rgb(255, 140, 38);
pub const ORANGE_BG: Color = Color::Rgb(82, 34, 8);

pub const CRIMSON: Color = Color::Rgb(255, 76, 76);
pub const CRIMSON_BG: Color = Color::Rgb(112, 16, 26);

pub const MAGENTA: Color = Color::Rgb(204, 138, 255);
pub const MAGENTA_BG: Color = Color::Rgb(52, 22, 74);

pub const INDIGO: Color = Color::Rgb(136, 148, 252);
pub const INDIGO_BG: Color = Color::Rgb(24, 28, 68);
pub const BLUE: Color = Color::Rgb(96, 165, 250);
pub const BLUE_BG: Color = Color::Rgb(14, 30, 62);
pub const TEAL: Color = Color::Rgb(45, 212, 191);
pub const TEAL_BG: Color = Color::Rgb(10, 42, 46);
pub const SLATE_DIM: Color = Color::Rgb(74, 92, 124);
pub const SLATE_BG: Color = Color::Rgb(15, 26, 46);

// ---------------------------------------------------------------------------
// Formatting Helpers
// ---------------------------------------------------------------------------

/// Format a byte count into human-readable units (B, KB, MB, GB, TB).
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;

    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} TB", b / TB)
    } else if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

/// Format a rate given in KB/s into KB/s, MB/s, or GB/s.
pub fn format_rate_kbps(kbps: u64) -> String {
    if kbps >= 1024 * 1024 {
        format!("{:.2} GB/s", kbps as f64 / (1024.0 * 1024.0))
    } else if kbps >= 1024 {
        format!("{:.1} MB/s", kbps as f64 / 1024.0)
    } else {
        format!("{} KB/s", kbps)
    }
}

/// Compact rate string for narrow header layouts.
pub fn format_rate_compact(kbps: u64) -> String {
    if kbps >= 1024 * 1024 {
        format!("{:.1}G/s", kbps as f64 / (1024.0 * 1024.0))
    } else if kbps >= 1024 {
        format!("{:.1}M/s", kbps as f64 / 1024.0)
    } else {
        format!("{}K/s", kbps)
    }
}

/// Format large counts compactly (e.g., 12.4k, 1.3M).
pub fn format_count(n: u64) -> String {
    if n >= 1_000_000_000 {
        format!("{:.2}B", n as f64 / 1_000_000_000.0)
    } else if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 10_000 {
        format!("{:.1}k", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

/// Format a UTC timestamp as HH:MM:SS.
pub fn format_hms(ts: DateTime<Utc>) -> String {
    ts.format("%H:%M:%S").to_string()
}

/// Format a UTC timestamp in the user's local timezone as HH:MM:SS.
pub fn format_local_hms(ts: DateTime<Utc>) -> String {
    ts.with_timezone(&Local).format("%H:%M:%S").to_string()
}

/// Format an elapsed duration in seconds into a crisp human-readable string (e.g. `42s`, `12m 08s`, `2h 15m`, `1d 04h`).
pub fn format_duration(total_secs: i64) -> String {
    let secs = total_secs.max(0);
    if secs < 60 {
        format!("{}s", secs)
    } else if secs < 3600 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else if secs < 86_400 {
        format!("{}h {:02}m", secs / 3600, (secs % 3600) / 60)
    } else {
        format!("{}d {:02}h", secs / 86_400, (secs % 86_400) / 3600)
    }
}

/// Format a UTC timestamp as a concise relative age.
pub fn format_age(ts: DateTime<Utc>) -> String {
    let secs = Utc::now().signed_duration_since(ts).num_seconds().max(0);
    if secs < 5 {
        "now".to_string()
    } else if secs < 60 {
        format!("{}s ago", secs)
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86_400 {
        format!("{}h ago", secs / 3600)
    } else {
        format!("{}d ago", secs / 86_400)
    }
}

/// UTF-8 safe string truncation with ellipsis.
pub fn truncate(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    if max_chars == 1 {
        return "…".to_string();
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

/// Shorten a verbose model label for the header status pill.
pub fn short_model_name(model: &str) -> String {
    let trimmed = model.trim();
    if let Some(idx) = trimmed.find("-Instruct") {
        return trimmed[..idx].to_string();
    }
    if let Some(idx) = trimmed.find(' ') {
        return trimmed[..idx].to_string();
    }
    truncate(trimmed, 18)
}

// ---------------------------------------------------------------------------
// Semantic Badges & Styles
// ---------------------------------------------------------------------------

pub fn verdict_color(verdict: TrustVerdict) -> Color {
    match verdict {
        TrustVerdict::VerifiedBenign => EMERALD,
        TrustVerdict::PendingAi => AMBER,
        TrustVerdict::Unverified => AMBER,
        TrustVerdict::Suspicious => ORANGE,
        TrustVerdict::Threat => CRIMSON,
        TrustVerdict::Dismissed => SLATE_DIM,
    }
}

pub fn verdict_bg(verdict: TrustVerdict) -> Color {
    match verdict {
        TrustVerdict::VerifiedBenign => EMERALD_BG,
        TrustVerdict::PendingAi => AMBER_BG,
        TrustVerdict::Unverified => AMBER_BG,
        TrustVerdict::Suspicious => ORANGE_BG,
        TrustVerdict::Threat => CRIMSON_BG,
        TrustVerdict::Dismissed => SLATE_BG,
    }
}

/// Styled verdict pill badge.
pub fn verdict_badge(verdict: TrustVerdict) -> Span<'static> {
    Span::styled(
        format!(" {} ", verdict.label()),
        Style::default()
            .fg(verdict_color(verdict))
            .bg(verdict_bg(verdict))
            .add_modifier(Modifier::BOLD),
    )
}

/// Compact fixed-width verdict badge for dense tables.
pub fn verdict_badge_compact(verdict: TrustVerdict) -> Span<'static> {
    let txt = match verdict {
        TrustVerdict::VerifiedBenign => " VERIFIED ",
        TrustVerdict::PendingAi => " PEND AI  ",
        TrustVerdict::Unverified => " UNVERIF  ",
        TrustVerdict::Suspicious => " SUSPIC   ",
        TrustVerdict::Threat => "  THREAT  ",
        TrustVerdict::Dismissed => " DISMISS  ",
    };
    Span::styled(
        txt,
        Style::default()
            .fg(verdict_color(verdict))
            .bg(verdict_bg(verdict))
            .add_modifier(Modifier::BOLD),
    )
}

/// Style for a network error / audit log severity.
pub fn severity_style(severity: Severity) -> Style {
    match severity {
        Severity::Critical => Style::default().fg(CRIMSON).add_modifier(Modifier::BOLD),
        Severity::High => Style::default().fg(ORANGE).add_modifier(Modifier::BOLD),
        Severity::Medium => Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        Severity::Low => Style::default().fg(CYAN),
        Severity::Info => Style::default().fg(TEXT_SECONDARY),
    }
}

pub fn severity_badge(severity: Severity) -> Span<'static> {
    let (label, fg, bg) = match severity {
        Severity::Critical => (" CRIT ", CRIMSON, CRIMSON_BG),
        Severity::High => (" HIGH ", ORANGE, ORANGE_BG),
        Severity::Medium => (" MED  ", AMBER, AMBER_BG),
        Severity::Low => (" LOW  ", CYAN, CYAN_BG),
        Severity::Info => (" INFO ", TEXT_SECONDARY, SLATE_BG),
    };
    Span::styled(
        label,
        Style::default().fg(fg).bg(bg).add_modifier(Modifier::BOLD),
    )
}

pub fn risk_color(score: u8) -> Color {
    match score {
        0..=24 => EMERALD,
        25..=49 => AMBER,
        50..=74 => ORANGE,
        _ => CRIMSON,
    }
}

/// Visual block risk gauge returning styled spans: e.g., `██████░░░░ 64`.
pub fn risk_bar_spans(score: u8, width: usize) -> Vec<Span<'static>> {
    let clamped = score.min(100);
    let filled = ((clamped as usize) * width + 50) / 100;
    let filled = filled.min(width);
    let empty = width.saturating_sub(filled);
    let color = risk_color(clamped);

    vec![
        Span::styled("█".repeat(filled), Style::default().fg(color)),
        Span::styled("░".repeat(empty), Style::default().fg(BORDER_DIM)),
        Span::styled(
            format!(" {:>2}", clamped),
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        ),
    ]
}

/// Visual block risk gauge as a styled `Line<'static>`.
pub fn risk_bar(score: u8, width: usize) -> Line<'static> {
    Line::from(risk_bar_spans(score, width))
}

/// Direction indicator badge with cohesive solid background distinction across all views.
pub fn direction_span(direction: Direction) -> Span<'static> {
    match direction {
        Direction::Inbound => Span::styled(
            "<- IN ",
            Style::default()
                .fg(CYAN_BRIGHT)
                .bg(CYAN_BG)
                .add_modifier(Modifier::BOLD),
        ),
        Direction::Outbound => Span::styled(
            "-> OUT",
            Style::default()
                .fg(EMERALD)
                .bg(EMERALD_BG)
                .add_modifier(Modifier::BOLD),
        ),
        Direction::Local => Span::styled(
            "<> LOC",
            Style::default().fg(TEXT_SECONDARY).bg(SLATE_BG),
        ),
        Direction::Unknown => Span::styled(
            "?? UNK",
            Style::default().fg(TEXT_MUTED).bg(SLATE_BG),
        ),
    }
}

pub fn protocol_color(proto: Protocol) -> Color {
    match proto {
        Protocol::Tls => INDIGO,
        Protocol::Tcp => BLUE,
        Protocol::Udp => TEAL,
        Protocol::Dns => MAGENTA,
        Protocol::Http => AMBER,
        Protocol::Icmp => ORANGE,
        Protocol::Other(_) => TEXT_SECONDARY,
    }
}

pub fn protocol_bg(proto: Protocol) -> Color {
    match proto {
        Protocol::Tls => INDIGO_BG,
        Protocol::Tcp => BLUE_BG,
        Protocol::Udp => TEAL_BG,
        Protocol::Dns => MAGENTA_BG,
        Protocol::Http => AMBER_BG,
        Protocol::Icmp => ORANGE_BG,
        Protocol::Other(_) => SLATE_BG,
    }
}

/// Compact 4-char protocol badge with cohesive solid background chip.
pub fn protocol_span(proto: Protocol) -> Span<'static> {
    Span::styled(
        format!("{:<4}", proto),
        Style::default()
            .fg(protocol_color(proto))
            .bg(protocol_bg(proto))
            .add_modifier(Modifier::BOLD),
    )
}

/// Padded 6-char protocol chip (` TLS  `, ` HTTP `) for wide live-stream / inspector layouts.
pub fn protocol_pill(proto: Protocol) -> Span<'static> {
    Span::styled(
        format!(" {:<4} ", proto),
        Style::default()
            .fg(protocol_color(proto))
            .bg(protocol_bg(proto))
            .add_modifier(Modifier::BOLD),
    )
}

pub fn scope_span(scope: IpScope) -> Span<'static> {
    let (fg, bg) = match scope {
        IpScope::Public => (CYAN_BRIGHT, CYAN_BG),
        IpScope::PrivateLan => (EMERALD, EMERALD_BG),
        IpScope::Loopback => (TEXT_MUTED, SLATE_BG),
        IpScope::LinkLocal => (TEAL, TEAL_BG),
        IpScope::Multicast => (MAGENTA, MAGENTA_BG),
        IpScope::VpnOrCgnat => (AMBER, AMBER_BG),
    };
    Span::styled(
        scope.to_string(),
        Style::default().fg(fg).bg(bg).add_modifier(Modifier::BOLD),
    )
}

pub fn capture_mode_pill(mode: CaptureMode) -> Span<'static> {
    let (fg, bg) = match mode {
        CaptureMode::RawPacketAndProcess => (EMERALD, EMERALD_BG),
        CaptureMode::ConnectionAndMib => (AMBER, AMBER_BG),
        CaptureMode::DemoSimulation => (MAGENTA, MAGENTA_BG),
    };
    Span::styled(
        format!(" {} ", mode),
        Style::default().fg(fg).bg(bg).add_modifier(Modifier::BOLD),
    )
}

pub fn ai_state_style(state: AiEngineState) -> (Color, Color) {
    match state {
        AiEngineState::ReadyIdle => (EMERALD, EMERALD_BG),
        AiEngineState::Assessing => (CYAN_BRIGHT, CYAN_BG),
        AiEngineState::Downloading => (TEXT_BRIGHT, BG_TITLE_FOCUS),
        AiEngineState::Starting => (AMBER, AMBER_BG),
        AiEngineState::DegradedHeuristicsOnly => (ORANGE, ORANGE_BG),
        AiEngineState::Disabled => (SLATE_DIM, SLATE_BG),
    }
}

// ---------------------------------------------------------------------------
// Reusable Widget Builders (Solid-Color Container Label Titles)
// ---------------------------------------------------------------------------

/// Choose a solid background color for a container's title chip based on its accent/importance.
pub fn title_bg_for_accent(accent: Color) -> Color {
    if accent == CRIMSON {
        BG_TITLE_ALERT
    } else if accent == ORANGE || accent == AMBER {
        BG_TITLE_WARN
    } else if accent == EMERALD {
        BG_TITLE_SUCCESS
    } else if accent == CYAN || accent == CYAN_BRIGHT || accent == BORDER_FOCUS {
        BG_TITLE_FOCUS
    } else if accent == BORDER_DIM || accent == SLATE_DIM {
        BG_TITLE_MUTED
    } else {
        BG_TITLE_PRIMARY
    }
}

/// Apply a solid background chip color to all spans in a title `Line` that do not already carry
/// their own explicit pill background, ensuring crisp container labels across every view.
pub fn solid_title_line<'a>(title: impl Into<Line<'a>>, bg: Color) -> Line<'a> {
    let mut line: Line<'a> = title.into();
    let is_high_contrast_bg = bg == BG_TITLE_ALERT || bg == BG_TITLE_WARN || bg == BG_TITLE_FOCUS;
    for span in &mut line.spans {
        if span.style.bg.is_none() {
            span.style = span.style.bg(bg);
            if is_high_contrast_bg {
                if span.style.fg.is_none()
                    || span.style.fg == Some(TEXT_PRIMARY)
                    || span.style.fg == Some(TEXT_SECONDARY)
                {
                    span.style = span.style.fg(TEXT_BRIGHT);
                }
            } else if span.style.fg == Some(TEXT_PRIMARY) {
                span.style = span.style.fg(TEXT_BRIGHT);
            }
        }
    }
    line
}

/// Rounded deep-blue panel block with solid-color title chip and importance-tiered border.
pub fn panel_block<'a>(title: impl Into<Line<'a>>, focused: bool) -> Block<'a> {
    let border_color = if focused { BORDER_FOCUS } else { BORDER_DIM };
    let title_bg = if focused {
        BG_TITLE_FOCUS
    } else {
        BG_TITLE_MUTED
    };
    Block::default()
        .title(solid_title_line(title, title_bg))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(BG_SURFACE).fg(TEXT_PRIMARY))
}

/// Rounded panel block with custom accent border color, matching solid-color title chip, and inner padding.
pub fn accented_block<'a>(title: impl Into<Line<'a>>, border_color: Color) -> Block<'a> {
    let title_bg = title_bg_for_accent(border_color);
    Block::default()
        .title(solid_title_line(title, title_bg))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(BG_SURFACE).fg(TEXT_PRIMARY))
        .padding(Padding::horizontal(1))
}

/// Modal container block with solid-color title chip.
pub fn modal_block<'a>(title: impl Into<Line<'a>>, border_color: Color) -> Block<'a> {
    let title_bg = title_bg_for_accent(border_color);
    Block::default()
        .title(solid_title_line(title, title_bg))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(BG_MODAL).fg(TEXT_PRIMARY))
        .padding(Padding::new(1, 1, 0, 0))
}

/// Consistent table header row styling with solid elevated slate-navy band.
pub fn table_header<'a>(columns: &[&'a str]) -> Row<'a> {
    let cells = columns.iter().map(|c| {
        Cell::from(*c).style(
            Style::default()
                .fg(CYAN_BRIGHT)
                .add_modifier(Modifier::BOLD),
        )
    });
    Row::new(cells)
        .style(Style::default().bg(BG_TITLE_MUTED))
        .height(1)
}

/// Alternating zebra row background style.
pub fn zebra_row_style(idx: usize) -> Style {
    if idx % 2 == 0 {
        Style::default().bg(BG_SURFACE).fg(TEXT_PRIMARY)
    } else {
        Style::default().bg(BG_SURFACE_ALT).fg(TEXT_PRIMARY)
    }
}

/// Selected row highlight style (high-contrast active focus).
pub fn row_highlight_style() -> Style {
    Style::default()
        .bg(BG_SELECTED)
        .fg(TEXT_BRIGHT)
        .add_modifier(Modifier::BOLD)
}

/// Keycap legend pair `[key] label`.
pub fn key_hint(key: &'static str, label: &'static str) -> Vec<Span<'static>> {
    vec![
        Span::styled(
            format!("[{}]", key),
            Style::default()
                .fg(CYAN_BRIGHT)
                .bg(BG_CHIP)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!(" {}  ", label), Style::default().fg(TEXT_SECONDARY)),
    ]
}
