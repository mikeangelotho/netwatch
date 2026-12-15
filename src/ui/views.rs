use ratatui::layout::{Alignment, Constraint, Direction as LayoutDirection, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Paragraph, Row, Scrollbar, ScrollbarOrientation,
    ScrollbarState, Table, TableState, Wrap,
};
use ratatui::Frame;

use crate::types::{
    AppSnapshot, Direction, EndpointRecord, ErrorKind, ExportEndpointSort, ExportQueueFilter,
    ExportQueueSort, NetworkError, QueueItem, Severity, TrafficEvent, TrustVerdict,
};
use crate::ui::theme;

// ---------------------------------------------------------------------------
// Scroll-Lock & Stream Freeze Presentation Types
// ---------------------------------------------------------------------------

/// Scroll-lock state passed into table views so toolbars and borders display
/// consistent amber lock indicators and live delta counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScrollLockIndicator {
    pub locked: bool,
    pub new_items: usize,
}

/// Freeze state for Tab [6] Live Stream distinguishing manual `[Space]` pause
/// from automatic scroll-lock when scrolled away from row 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamFreezeMode {
    Live,
    ScrollLocked { new_events: usize },
    ManualPaused { new_events: usize },
}

impl StreamFreezeMode {
    pub fn is_frozen(self) -> bool {
        !matches!(self, StreamFreezeMode::Live)
    }
}

fn format_lock_badge(new_items: usize, compact: bool) -> String {
    if compact {
        if new_items > 0 {
            format!(" LOCKED (+{} new) [g/↑: Live] ", new_items)
        } else {
            " LOCKED [g/↑: Live] ".to_string()
        }
    } else if new_items > 0 {
        format!(" SCROLL LOCKED (+{} new) [g/↑: Live] ", new_items)
    } else {
        " SCROLL LOCKED [g/↑: Live] ".to_string()
    }
}

fn lock_badge_span(text: String) -> Span<'static> {
    Span::styled(
        text,
        Style::default()
            .fg(theme::AMBER)
            .bg(theme::AMBER_BG)
            .add_modifier(Modifier::BOLD),
    )
}

fn table_panel_block_with_bg<'a>(
    title: Line<'a>,
    locked: bool,
    live_border: Color,
    live_title_bg: Color,
) -> Block<'a> {
    if locked {
        Block::default()
            .title(theme::solid_title_line(title, theme::BG_TITLE_WARN))
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(theme::AMBER))
            .style(Style::default().bg(theme::BG_SURFACE).fg(theme::TEXT_PRIMARY))
    } else {
        Block::default()
            .title(theme::solid_title_line(title, live_title_bg))
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(live_border))
            .style(Style::default().bg(theme::BG_SURFACE).fg(theme::TEXT_PRIMARY))
    }
}

fn table_panel_block<'a>(title: Line<'a>, locked: bool) -> Block<'a> {
    table_panel_block_with_bg(title, locked, theme::BORDER_FOCUS, theme::BG_TITLE_FOCUS)
}

// ---------------------------------------------------------------------------
// Filter & Sort State Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueFilter {
    All,
    Threats,
    Suspicious,
    Unverified,
    PendingAi,
    Dismissed,
    Verified,
}

impl QueueFilter {
    pub fn next(self) -> Self {
        match self {
            QueueFilter::All => QueueFilter::Threats,
            QueueFilter::Threats => QueueFilter::Suspicious,
            QueueFilter::Suspicious => QueueFilter::Unverified,
            QueueFilter::Unverified => QueueFilter::PendingAi,
            QueueFilter::PendingAi => QueueFilter::Dismissed,
            QueueFilter::Dismissed => QueueFilter::Verified,
            QueueFilter::Verified => QueueFilter::All,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            QueueFilter::All => "All",
            QueueFilter::Threats => "Threats",
            QueueFilter::Suspicious => "Suspicious",
            QueueFilter::Unverified => "Unverified",
            QueueFilter::PendingAi => "PendingAI",
            QueueFilter::Dismissed => "Dismissed",
            QueueFilter::Verified => "Verified",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            QueueFilter::All => "All",
            QueueFilter::Threats => "Thr",
            QueueFilter::Suspicious => "Susp",
            QueueFilter::Unverified => "Unv",
            QueueFilter::PendingAi => "Pend",
            QueueFilter::Dismissed => "Dism",
            QueueFilter::Verified => "Verif",
        }
    }

    pub fn matches(self, verdict: TrustVerdict) -> bool {
        match self {
            QueueFilter::All => true,
            QueueFilter::Threats => verdict == TrustVerdict::Threat,
            QueueFilter::Suspicious => verdict == TrustVerdict::Suspicious,
            QueueFilter::Unverified => verdict == TrustVerdict::Unverified,
            QueueFilter::PendingAi => verdict == TrustVerdict::PendingAi,
            QueueFilter::Dismissed => verdict == TrustVerdict::Dismissed,
            QueueFilter::Verified => verdict == TrustVerdict::VerifiedBenign,
        }
    }
}

impl From<QueueFilter> for ExportQueueFilter {
    fn from(filter: QueueFilter) -> Self {
        match filter {
            QueueFilter::All => ExportQueueFilter::All,
            QueueFilter::Threats => ExportQueueFilter::Threats,
            QueueFilter::Suspicious => ExportQueueFilter::Suspicious,
            QueueFilter::Unverified => ExportQueueFilter::Unverified,
            QueueFilter::PendingAi => ExportQueueFilter::PendingAi,
            QueueFilter::Dismissed => ExportQueueFilter::Dismissed,
            QueueFilter::Verified => ExportQueueFilter::Verified,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueSort {
    Risk,
    Recent,
    Volume,
}

impl QueueSort {
    pub fn next(self) -> Self {
        match self {
            QueueSort::Risk => QueueSort::Recent,
            QueueSort::Recent => QueueSort::Volume,
            QueueSort::Volume => QueueSort::Risk,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            QueueSort::Risk => "Risk",
            QueueSort::Recent => "Recent",
            QueueSort::Volume => "Volume",
        }
    }
}

impl From<QueueSort> for ExportQueueSort {
    fn from(sort: QueueSort) -> Self {
        match sort {
            QueueSort::Risk => ExportQueueSort::Risk,
            QueueSort::Recent => ExportQueueSort::Recent,
            QueueSort::Volume => ExportQueueSort::Volume,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointSort {
    Risk,
    Bytes,
    Errors,
    Recent,
}

impl EndpointSort {
    pub fn next(self) -> Self {
        match self {
            EndpointSort::Risk => EndpointSort::Bytes,
            EndpointSort::Bytes => EndpointSort::Errors,
            EndpointSort::Errors => EndpointSort::Recent,
            EndpointSort::Recent => EndpointSort::Risk,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            EndpointSort::Risk => "Risk",
            EndpointSort::Bytes => "Bytes",
            EndpointSort::Errors => "Errors",
            EndpointSort::Recent => "Recent",
        }
    }
}

impl From<EndpointSort> for ExportEndpointSort {
    fn from(sort: EndpointSort) -> Self {
        match sort {
            EndpointSort::Risk => ExportEndpointSort::Risk,
            EndpointSort::Bytes => ExportEndpointSort::Bytes,
            EndpointSort::Errors => ExportEndpointSort::Errors,
            EndpointSort::Recent => ExportEndpointSort::Recent,
        }
    }
}

// ---------------------------------------------------------------------------
// Deterministic Filtering & Sorting Helpers (shared by render + key handlers)
// ---------------------------------------------------------------------------

pub fn filtered_queue_indices(
    queue: &[QueueItem],
    filter: QueueFilter,
    sort: QueueSort,
    query: &str,
) -> Vec<usize> {
    let q = query.trim().to_lowercase();
    let mut indices: Vec<usize> = queue
        .iter()
        .enumerate()
        .filter(|(_, item)| filter.matches(item.verdict))
        .filter(|(_, item)| q.is_empty() || queue_matches_query(item, &q))
        .map(|(i, _)| i)
        .collect();

    indices.sort_by(|&a, &b| {
        let ia = &queue[a];
        let ib = &queue[b];
        match sort {
            QueueSort::Risk => ib
                .risk_score
                .cmp(&ia.risk_score)
                .then_with(|| ib.verdict.severity_rank().cmp(&ia.verdict.severity_rank()))
                .then_with(|| ib.last_seen.cmp(&ia.last_seen))
                .then_with(|| ia.id.cmp(&ib.id)),
            QueueSort::Recent => ib
                .last_seen
                .cmp(&ia.last_seen)
                .then_with(|| ib.risk_score.cmp(&ia.risk_score))
                .then_with(|| ia.id.cmp(&ib.id)),
            QueueSort::Volume => ib
                .bytes
                .cmp(&ia.bytes)
                .then_with(|| ib.packets.cmp(&ia.packets))
                .then_with(|| ia.id.cmp(&ib.id)),
        }
    });

    indices
}

fn queue_matches_query(item: &QueueItem, q: &str) -> bool {
    if item.origin_ip.to_string().to_lowercase().contains(q)
        || item.destination_ip.to_string().to_lowercase().contains(q)
        || item.origin_port.to_string().contains(q)
        || item.destination_port.to_string().contains(q)
        || item.protocol.to_string().to_lowercase().contains(q)
        || item.verdict.label().to_lowercase().contains(q)
        || item.id.to_string().contains(q)
    {
        return true;
    }
    if let Some(h) = &item.hostname {
        if h.to_lowercase().contains(q) {
            return true;
        }
    }
    if let Some(p) = &item.process {
        if p.name.to_lowercase().contains(q) {
            return true;
        }
        if let Some(path) = &p.exe_path {
            if path.to_lowercase().contains(q) {
                return true;
            }
        }
    }
    if let Some(ai) = &item.ai_assessment {
        if ai.category.to_lowercase().contains(q) || ai.summary.to_lowercase().contains(q) {
            return true;
        }
    }
    item.heuristic_reasons
        .iter()
        .any(|r| r.to_lowercase().contains(q))
}

pub fn filtered_endpoint_indices(
    endpoints: &[EndpointRecord],
    sort: EndpointSort,
    query: &str,
) -> Vec<usize> {
    let q = query.trim().to_lowercase();
    let mut indices: Vec<usize> = endpoints
        .iter()
        .enumerate()
        .filter(|(_, ep)| q.is_empty() || endpoint_matches_query(ep, &q))
        .map(|(i, _)| i)
        .collect();

    indices.sort_by(|&a, &b| {
        let ea = &endpoints[a];
        let eb = &endpoints[b];
        match sort {
            EndpointSort::Risk => eb
                .risk_score
                .cmp(&ea.risk_score)
                .then_with(|| eb.verdict.severity_rank().cmp(&ea.verdict.severity_rank()))
                .then_with(|| eb.total_bytes().cmp(&ea.total_bytes()))
                .then_with(|| ea.ip.cmp(&eb.ip)),
            EndpointSort::Bytes => eb
                .total_bytes()
                .cmp(&ea.total_bytes())
                .then_with(|| eb.risk_score.cmp(&ea.risk_score))
                .then_with(|| ea.ip.cmp(&eb.ip)),
            EndpointSort::Errors => eb
                .error_count
                .cmp(&ea.error_count)
                .then_with(|| eb.risk_score.cmp(&ea.risk_score))
                .then_with(|| ea.ip.cmp(&eb.ip)),
            EndpointSort::Recent => eb
                .last_seen
                .cmp(&ea.last_seen)
                .then_with(|| eb.risk_score.cmp(&ea.risk_score))
                .then_with(|| ea.ip.cmp(&eb.ip)),
        }
    });

    indices
}

fn endpoint_matches_query(ep: &EndpointRecord, q: &str) -> bool {
    if ep.ip.to_string().to_lowercase().contains(q)
        || ep.scope.to_string().to_lowercase().contains(q)
        || ep.verdict.label().to_lowercase().contains(q)
    {
        return true;
    }
    if ep.hostnames.iter().any(|h| h.to_lowercase().contains(q)) {
        return true;
    }
    if ep.processes.iter().any(|p| p.to_lowercase().contains(q)) {
        return true;
    }
    if ep.ports_seen.iter().any(|p| p.to_string().contains(q)) {
        return true;
    }
    if let Some(cat) = &ep.ai_category {
        if cat.to_lowercase().contains(q) {
            return true;
        }
    }
    if let Some(sum) = &ep.ai_summary {
        if sum.to_lowercase().contains(q) {
            return true;
        }
    }
    false
}

pub fn filtered_error_indices(errors: &[NetworkError], query: &str) -> Vec<usize> {
    let q = query.trim().to_lowercase();
    errors
        .iter()
        .enumerate()
        .filter(|(_, e)| q.is_empty() || error_matches_query(e, &q))
        .map(|(i, _)| i)
        .collect()
}

fn error_matches_query(err: &NetworkError, q: &str) -> bool {
    if err.kind.to_string().to_lowercase().contains(q)
        || err.severity.to_string().to_lowercase().contains(q)
        || err.detail.to_lowercase().contains(q)
    {
        return true;
    }
    if let Some(ip) = err.src_ip {
        if ip.to_string().to_lowercase().contains(q) {
            return true;
        }
    }
    if let Some(ip) = err.dst_ip {
        if ip.to_string().to_lowercase().contains(q) {
            return true;
        }
    }
    if let Some(d) = &err.domain {
        if d.to_lowercase().contains(q) {
            return true;
        }
    }
    if let Some(p) = &err.process {
        if p.name.to_lowercase().contains(q) {
            return true;
        }
    }
    false
}

pub fn filtered_stream_indices(stream: &[TrafficEvent], query: &str) -> Vec<usize> {
    let q = query.trim().to_lowercase();
    stream
        .iter()
        .enumerate()
        .filter(|(_, ev)| q.is_empty() || stream_matches_query(ev, &q))
        .map(|(i, _)| i)
        .collect()
}

fn stream_matches_query(ev: &TrafficEvent, q: &str) -> bool {
    if ev.src_ip.to_string().to_lowercase().contains(q)
        || ev.dst_ip.to_string().to_lowercase().contains(q)
        || ev.src_port.to_string().contains(q)
        || ev.dst_port.to_string().contains(q)
        || ev.protocol.to_string().to_lowercase().contains(q)
        || ev.direction.to_string().to_lowercase().contains(q)
    {
        return true;
    }
    if let Some(h) = &ev.hostname {
        if h.to_lowercase().contains(q) {
            return true;
        }
    }
    if let Some(p) = &ev.process {
        if p.name.to_lowercase().contains(q) {
            return true;
        }
    }
    if let Some(n) = &ev.note {
        if n.to_lowercase().contains(q) {
            return true;
        }
    }
    if let Some(f) = &ev.tcp_flags {
        if f.to_lowercase().contains(q) {
            return true;
        }
    }
    if let Some(s) = &ev.tcp_state {
        if s.to_lowercase().contains(q) {
            return true;
        }
    }
    false
}

/// Ensure table selection stays within [0, len - 1] (or None if empty).
pub fn clamp_table_selection(state: &mut TableState, len: usize) -> Option<usize> {
    if len == 0 {
        state.select(None);
        return None;
    }
    let idx = state.selected().unwrap_or(0).min(len - 1);
    state.select(Some(idx));
    Some(idx)
}

// ---------------------------------------------------------------------------
// Tab [2]: Threat Queue (62% Table / 38% Live Inspector)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub fn render_threat_queue(
    frame: &mut Frame,
    area: Rect,
    queue: &[QueueItem],
    filter: QueueFilter,
    sort: QueueSort,
    query: &str,
    lock: ScrollLockIndicator,
    table_state: &mut TableState,
) -> Rect {
    let rows = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(6)])
        .split(area);

    let indices = filtered_queue_indices(queue, filter, sort, query);
    let selected_pos = clamp_table_selection(table_state, indices.len());
    let selected_item = selected_pos.map(|pos| &queue[indices[pos]]);

    render_queue_toolbar(
        frame,
        rows[0],
        filter,
        sort,
        query,
        lock,
        indices.len(),
        queue.len(),
    );

    let split = Layout::default()
        .direction(LayoutDirection::Horizontal)
        .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
        .split(rows[1]);

    let table_body_area = render_queue_table(frame, split[0], queue, &indices, lock, table_state);
    render_queue_inspector(frame, split[1], selected_item);

    table_body_area
}

#[allow(clippy::too_many_arguments)]
fn render_queue_toolbar(
    frame: &mut Frame,
    area: Rect,
    filter: QueueFilter,
    sort: QueueSort,
    query: &str,
    lock: ScrollLockIndicator,
    shown: usize,
    total: usize,
) {
    let mut spans = vec![
        Span::styled(
            " [t] Filter: ",
            Style::default()
                .fg(theme::CYAN_BRIGHT)
                .add_modifier(Modifier::BOLD),
        ),
    ];

    let all_filters = [
        QueueFilter::All,
        QueueFilter::Threats,
        QueueFilter::Suspicious,
        QueueFilter::Unverified,
        QueueFilter::PendingAi,
        QueueFilter::Dismissed,
        QueueFilter::Verified,
    ];
    let compact_filters = area.width < 118;
    for (i, f) in all_filters.iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled("│", Style::default().fg(theme::BORDER_DIM)));
        }
        let active = *f == filter;
        let style = if active {
            let color = match f {
                QueueFilter::Threats => theme::CRIMSON,
                QueueFilter::Suspicious => theme::ORANGE,
                QueueFilter::Unverified => theme::AMBER,
                QueueFilter::PendingAi => theme::AMBER,
                QueueFilter::Dismissed => theme::TEXT_SECONDARY,
                QueueFilter::Verified => theme::EMERALD,
                QueueFilter::All => theme::CYAN_BRIGHT,
            };
            Style::default()
                .fg(theme::BG_APP)
                .bg(color)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme::TEXT_SECONDARY)
        };
        let lbl = if compact_filters { f.short_label() } else { f.label() };
        spans.push(Span::styled(format!(" {} ", lbl), style));
    }

    spans.push(Span::styled("  [s] Sort: ", Style::default().fg(theme::CYAN_BRIGHT)));
    spans.push(Span::styled(
        format!(" {} ", sort.label()),
        Style::default()
            .fg(theme::TEXT_PRIMARY)
            .bg(theme::BG_CHIP)
            .add_modifier(Modifier::BOLD),
    ));

    if !query.is_empty() {
        spans.push(Span::styled("  [/] ", Style::default().fg(theme::AMBER)));
        spans.push(Span::styled(
            format!(" \"{}\" ", theme::truncate(query, 18)),
            Style::default()
                .fg(theme::AMBER)
                .bg(theme::AMBER_BG)
                .add_modifier(Modifier::BOLD),
        ));
    }

    let right_text = format!(" {}/{} items ", shown, total);
    if lock.locked {
        let used_w: usize = spans.iter().map(|s| s.content.chars().count()).sum();
        let avail_left = (area.width as usize).saturating_sub(right_text.len());
        let full_badge = format_lock_badge(lock.new_items, false);
        let compact_badge = format_lock_badge(lock.new_items, true);
        if used_w + 2 + full_badge.chars().count() <= avail_left {
            spans.push(Span::raw("  "));
            spans.push(lock_badge_span(full_badge));
        } else if used_w + 2 + compact_badge.chars().count() <= avail_left {
            spans.push(Span::raw("  "));
            spans.push(lock_badge_span(compact_badge));
        }
    }

    let cols = Layout::default()
        .direction(LayoutDirection::Horizontal)
        .constraints([
            Constraint::Min(20),
            Constraint::Length(right_text.len() as u16),
        ])
        .split(area);

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(Style::default().bg(theme::BG_SURFACE_ALT)),
        cols[0],
    );
    frame.render_widget(
        Paragraph::new(Span::styled(
            right_text,
            Style::default().fg(theme::TEXT_MUTED),
        ))
        .alignment(Alignment::Right)
        .style(Style::default().bg(theme::BG_SURFACE_ALT)),
        cols[1],
    );
}

fn render_queue_table(
    frame: &mut Frame,
    area: Rect,
    queue: &[QueueItem],
    indices: &[usize],
    lock: ScrollLockIndicator,
    table_state: &mut TableState,
) -> Rect {
    let has_threat = indices
        .iter()
        .any(|&i| queue[i].verdict == TrustVerdict::Threat);
    let has_susp = indices
        .iter()
        .any(|&i| queue[i].verdict == TrustVerdict::Suspicious);

    let (live_border, live_title_bg, live_icon_fg) = if has_threat {
        (theme::CRIMSON, theme::BG_TITLE_ALERT, theme::TEXT_BRIGHT)
    } else if has_susp {
        (theme::ORANGE, theme::BG_TITLE_WARN, theme::TEXT_BRIGHT)
    } else {
        (theme::BORDER_FOCUS, theme::BG_TITLE_FOCUS, theme::CYAN_BRIGHT)
    };

    let title = if lock.locked {
        let full_badge = format_lock_badge(lock.new_items, false);
        let compact_badge = format_lock_badge(lock.new_items, true);
        let budget = area.width.saturating_sub(2) as usize;
        let (label, badge) = if 3 + 28 + full_badge.chars().count() + 1 <= budget {
            ("Threat & Verification Queue ", full_badge)
        } else if 3 + 13 + full_badge.chars().count() + 1 <= budget {
            ("Threat Queue ", full_badge)
        } else if 3 + 6 + full_badge.chars().count() + 1 <= budget {
            ("Queue ", full_badge)
        } else {
            ("Queue ", compact_badge)
        };
        Line::from(vec![
            Span::styled(" ! ", Style::default().fg(theme::TEXT_BRIGHT)),
            Span::styled(
                label,
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
            lock_badge_span(badge),
            Span::raw(" "),
        ])
    } else {
        Line::from(vec![
            Span::styled(" ! ", Style::default().fg(live_icon_fg)),
            Span::styled(
                "Threat & Verification Queue ",
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        ])
    };
    let block = table_panel_block_with_bg(title, lock.locked, live_border, live_title_bg);
    let inner = block.inner(area);

    if indices.is_empty() {
        let msg = Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                "No queue items match the active filter.",
                Style::default().fg(theme::TEXT_SECONDARY),
            )),
            Line::from(Span::styled(
                "Press [t] to cycle verdict filters or [Esc] to clear search.",
                Style::default().fg(theme::TEXT_MUTED),
            )),
        ])
        .alignment(Alignment::Center)
        .block(block);
        frame.render_widget(msg, area);
        return Rect::default();
    }

    let wide = inner.width >= 76;

    let rows: Vec<Row> = indices
        .iter()
        .enumerate()
        .map(|(row_idx, &item_idx)| {
            let item = &queue[item_idx];
            let src_ep = format!("{}:{}", item.origin_ip, item.origin_port);
            let dst_ep = format!("{}:{}", item.destination_ip, item.destination_port);
            let host_opt = item
                .hostname
                .as_deref()
                .filter(|h| !h.is_empty());
            let proc_name = item
                .process
                .as_ref()
                .map(|p| p.name.as_str())
                .unwrap_or("—");

            let risk_cell = if wide {
                Cell::from(theme::risk_bar(item.risk_score, 4))
            } else {
                Cell::from(Span::styled(
                    format!("{:>3}", item.risk_score),
                    Style::default()
                        .fg(theme::risk_color(item.risk_score))
                        .add_modifier(Modifier::BOLD),
                ))
            };

            let err_cell = if item.related_errors > 0 {
                Cell::from(Span::styled(
                    format!("{}", item.related_errors),
                    Style::default()
                        .fg(theme::CRIMSON)
                        .add_modifier(Modifier::BOLD),
                ))
            } else {
                Cell::from(Span::styled("0", Style::default().fg(theme::TEXT_MUTED)))
            };

            let flow_budget = (inner.width as usize).saturating_sub(if wide { 56 } else { 44 }).max(11);
            let high_alert = matches!(item.verdict, TrustVerdict::Threat | TrustVerdict::Suspicious);
            let muted_row = matches!(item.verdict, TrustVerdict::Dismissed | TrustVerdict::VerifiedBenign);
            let flow_line = format_flow_line(
                &src_ep,
                &dst_ep,
                host_opt,
                item.direction,
                flow_budget,
                high_alert,
                muted_row,
            );
            let proc_style = if item.process.is_some() {
                if item.verdict == TrustVerdict::Threat {
                    Style::default()
                        .fg(theme::TEXT_BRIGHT)
                        .add_modifier(Modifier::BOLD)
                } else if muted_row {
                    Style::default().fg(theme::TEXT_SECONDARY)
                } else {
                    Style::default().fg(theme::EMERALD)
                }
            } else {
                Style::default().fg(theme::TEXT_MUTED)
            };

            let proto_cell = if wide {
                Cell::from(theme::protocol_pill(item.protocol))
            } else {
                Cell::from(theme::protocol_span(item.protocol))
            };

            Row::new(vec![
                Cell::from(format!("#{}", item.id)).style(Style::default().fg(theme::TEXT_MUTED)),
                Cell::from(theme::verdict_badge_compact(item.verdict)),
                risk_cell,
                Cell::from(theme::direction_span(item.direction)),
                Cell::from(flow_line),
                proto_cell,
                Cell::from(theme::truncate(proc_name, if wide { 12 } else { 8 })).style(proc_style),
                err_cell,
            ])
            .style(theme::zebra_row_style(row_idx))
        })
        .collect();

    let widths = if wide {
        vec![
            Constraint::Length(5),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Length(6),
            Constraint::Min(18),
            Constraint::Length(6),
            Constraint::Length(12),
            Constraint::Length(4),
        ]
    } else {
        vec![
            Constraint::Length(3),
            Constraint::Length(10),
            Constraint::Length(3),
            Constraint::Length(6),
            Constraint::Min(11),
            Constraint::Length(4),
            Constraint::Length(8),
            Constraint::Length(3),
        ]
    };

    let table = Table::new(rows, widths)
        .header(theme::table_header(&[
            "ID",
            "Verdict",
            "Risk",
            "Dir",
            "Origin -> Destination (Host)",
            "Proto",
            "Process",
            "Errs",
        ]))
        .block(block)
        .row_highlight_style(theme::row_highlight_style())
        .highlight_symbol("> ")
        .column_spacing(1);

    frame.render_stateful_widget(table, area, table_state);
    render_table_scrollbar(
        frame,
        area,
        indices.len(),
        table_state.selected().unwrap_or(0),
        lock.locked,
    );

    Rect {
        x: inner.x,
        y: inner.y.saturating_add(1),
        width: inner.width,
        height: inner.height.saturating_sub(1),
    }
}

fn render_queue_inspector(frame: &mut Frame, area: Rect, item: Option<&QueueItem>) {
    let border_color = item
        .map(|i| theme::verdict_color(i.verdict))
        .unwrap_or(theme::BORDER_DIM);

    let icon_fg = if border_color == theme::CRIMSON || border_color == theme::ORANGE {
        theme::TEXT_BRIGHT
    } else {
        theme::CYAN_BRIGHT
    };

    let block = theme::accented_block(
        Line::from(vec![
            Span::styled(" > ", Style::default().fg(icon_fg)),
            Span::styled(
                "Live Triage Inspector ",
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        border_color,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let Some(item) = item else {
        let empty = Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                "Select a queue item to inspect",
                Style::default().fg(theme::TEXT_MUTED),
            )),
            Line::from(Span::styled(
                "heuristics, process lineage & AI verdict.",
                Style::default().fg(theme::TEXT_MUTED),
            )),
        ])
        .alignment(Alignment::Center);
        frame.render_widget(empty, inner);
        return;
    };

    if inner.height < 5 || inner.width < 16 {
        return;
    }

    let chunks = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([Constraint::Min(3), Constraint::Length(2)])
        .split(inner);

    let compact_h = chunks[0].height < 26;
    let max_val_w = (chunks[0].width as usize).saturating_sub(8).max(12);
    let mut lines: Vec<Line> = Vec::new();

    // Header: Verdict + Risk Gauge + ID
    let mut top = vec![
        theme::verdict_badge(item.verdict),
        Span::raw(" "),
    ];
    top.extend(theme::risk_bar_spans(item.risk_score, if compact_h { 6 } else { 8 }));
    top.push(Span::styled(
        format!(" #{}", item.id),
        Style::default().fg(theme::TEXT_MUTED),
    ));
    lines.push(Line::from(top));
    if !compact_h {
        lines.push(Line::from(""));
    }

    // Endpoint & Flow Metadata
    lines.push(Line::from(vec![
        Span::styled("Flow   ", Style::default().fg(theme::TEXT_MUTED)),
        theme::direction_span(item.direction),
        Span::raw(" "),
        theme::protocol_span(item.protocol),
        Span::raw(" "),
        theme::scope_span(item.remote_scope),
    ]));
    if compact_h {
        lines.push(Line::from(vec![
            Span::styled("Route  ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                theme::truncate(
                    &format!(
                        "{}:{} -> {}:{}",
                        item.origin_ip,
                        item.origin_port,
                        item.destination_ip,
                        item.destination_port
                    ),
                    max_val_w,
                ),
                Style::default().fg(theme::CYAN_BRIGHT),
            ),
        ]));
    } else {
        lines.push(Line::from(vec![
            Span::styled("Origin ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                format!("{}:{}", item.origin_ip, item.origin_port),
                Style::default().fg(theme::TEXT_PRIMARY),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Dest   ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                format!("{}:{}", item.destination_ip, item.destination_port),
                Style::default().fg(theme::CYAN_BRIGHT),
            ),
        ]));
    }
    lines.push(Line::from(vec![
        Span::styled("Host   ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(
            theme::truncate(
                item.hostname
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("(unresolved)"),
                max_val_w,
            ),
            Style::default().fg(if item.hostname.is_some() {
                theme::TEXT_PRIMARY
            } else {
                theme::TEXT_MUTED
            }),
        ),
    ]));

    // Process info & full path
    if let Some(proc_info) = &item.process {
        lines.push(Line::from(vec![
            Span::styled("Proc   ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                format!("{} (PID {})", proc_info.name, proc_info.pid),
                Style::default()
                    .fg(theme::EMERALD)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
        if let Some(path) = &proc_info.exe_path {
            let shown_path = if compact_h {
                theme::truncate(path, max_val_w)
            } else {
                path.clone()
            };
            lines.push(Line::from(vec![
                Span::styled("Path   ", Style::default().fg(theme::TEXT_MUTED)),
                Span::styled(shown_path, Style::default().fg(theme::TEXT_SECONDARY)),
            ]));
        }
    } else {
        lines.push(Line::from(vec![
            Span::styled("Proc   ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled("(unknown process)", Style::default().fg(theme::AMBER)),
        ]));
    }

    lines.push(Line::from(vec![
        Span::styled("Stats  ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(
            format!(
                "{} pkts • {} • ",
                theme::format_count(item.packets),
                theme::format_bytes(item.bytes)
            ),
            Style::default().fg(theme::TEXT_PRIMARY),
        ),
        Span::styled(
            format!("{} err", item.related_errors),
            Style::default().fg(if item.related_errors > 0 {
                theme::CRIMSON
            } else {
                theme::TEXT_MUTED
            }),
        ),
    ]));

    // Heuristic Signals
    if !compact_h {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(vec![
        Span::styled(
            "── Heuristic Signals ",
            Style::default()
                .fg(theme::AMBER)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("(score {})", item.heuristic_score),
            Style::default().fg(theme::TEXT_MUTED),
        ),
    ]));
    if item.heuristic_reasons.is_empty() {
        lines.push(Line::from(Span::styled(
            "  • No elevated heuristic flags",
            Style::default().fg(theme::TEXT_MUTED),
        )));
    } else {
        let max_reasons = if compact_h { 2 } else { 4 };
        for reason in item.heuristic_reasons.iter().take(max_reasons) {
            let text = if compact_h {
                theme::truncate(reason, (chunks[0].width as usize).saturating_sub(5).max(12))
            } else {
                reason.clone()
            };
            lines.push(Line::from(vec![
                Span::styled("  • ", Style::default().fg(theme::ORANGE)),
                Span::styled(text, Style::default().fg(theme::TEXT_PRIMARY)),
            ]));
        }
        if item.heuristic_reasons.len() > max_reasons {
            lines.push(Line::from(Span::styled(
                format!(
                    "    +{} more (press [Enter])",
                    item.heuristic_reasons.len() - max_reasons
                ),
                Style::default().fg(theme::TEXT_MUTED),
            )));
        }
    }

    // Autonomous AI Assessment Card
    if !compact_h {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(
        "── Autonomous AI Assessment ──",
        Style::default()
            .fg(theme::INDIGO)
            .add_modifier(Modifier::BOLD),
    )));

    if let Some(ai) = &item.ai_assessment {
        let ai_verdict: TrustVerdict = ai.verdict.into();
        let mut ai_hdr = vec![theme::verdict_badge(ai_verdict), Span::raw(" ")];
        ai_hdr.extend(theme::risk_bar_spans(ai.risk_score, 6));
        lines.push(Line::from(ai_hdr));

        lines.push(Line::from(vec![
            Span::styled("Category: ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                ai.category.clone(),
                Style::default()
                    .fg(theme::CYAN_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Summary:  ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(ai.summary.clone(), Style::default().fg(theme::TEXT_PRIMARY)),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Action:   ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                ai.recommended_action.clone(),
                Style::default()
                    .fg(theme::AMBER)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
        lines.push(Line::from(Span::styled(
            format!(
                "{} • {}ms • {}",
                theme::short_model_name(&ai.model_name),
                ai.latency_ms,
                theme::format_age(ai.assessed_at)
            ),
            Style::default().fg(theme::TEXT_MUTED),
        )));
    } else if item.verdict == TrustVerdict::PendingAi {
        lines.push(Line::from(Span::styled(
            "... Awaiting local LLM verdict...",
            Style::default().fg(theme::AMBER),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            "Not yet AI-assessed. Press [a] to run AI check.",
            Style::default().fg(theme::TEXT_MUTED),
        )));
    }

    if item.has_user_marking() {
        let mark_label = if item.verdict == TrustVerdict::Dismissed {
            "DISMISSED (press [d] or [u] to restore)"
        } else if item.user_verified || item.verdict == TrustVerdict::VerifiedBenign {
            "USER VERIFIED (press [v] or [u] to revert)"
        } else if item.user_flagged {
            "USER FLAGGED THREAT (press [f] or [u] to unflag)"
        } else {
            "MARKED (press [u] to revert)"
        };
        lines.push(Line::from(vec![
            Span::styled("Mark:     ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                mark_label,
                Style::default()
                    .fg(theme::AMBER)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
        if let Some(pv) = item.prior_verdict {
            let pr = item.prior_risk_score.unwrap_or(item.heuristic_score);
            lines.push(Line::from(vec![
                Span::styled("Prior:    ", Style::default().fg(theme::TEXT_MUTED)),
                Span::styled(
                    format!("{} (risk {})", pv.label(), pr),
                    Style::default().fg(theme::TEXT_SECONDARY),
                ),
            ]));
        }
    }

    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }),
        chunks[0],
    );

    // Pinned Direct Key Prompts (dynamic toggle labels reflecting reversible state)
    let v_lbl_wide = if item.user_verified || item.verdict == TrustVerdict::VerifiedBenign {
        " Unverify "
    } else {
        " Verify "
    };
    let f_lbl_wide = if item.user_flagged {
        " Unflag "
    } else {
        " Flag "
    };
    let d_lbl_wide = if item.verdict == TrustVerdict::Dismissed {
        " Restore "
    } else {
        " Dismiss "
    };
    let v_lbl_short = if item.user_verified || item.verdict == TrustVerdict::VerifiedBenign {
        "Unv "
    } else {
        "Ver "
    };
    let f_lbl_short = if item.user_flagged { "Unf " } else { "Flg " };
    let d_lbl_short = if item.verdict == TrustVerdict::Dismissed {
        "Rest "
    } else {
        "Dism "
    };

    let wide_actions = chunks[1].width >= 44;
    let actions = if wide_actions {
        let mut row1 = vec![
            Span::styled("[v]", Style::default().fg(theme::EMERALD).add_modifier(Modifier::BOLD)),
            Span::styled(v_lbl_wide, Style::default().fg(theme::TEXT_SECONDARY)),
            Span::styled("[f]", Style::default().fg(theme::CRIMSON).add_modifier(Modifier::BOLD)),
            Span::styled(f_lbl_wide, Style::default().fg(theme::TEXT_SECONDARY)),
            Span::styled("[d]", Style::default().fg(theme::AMBER).add_modifier(Modifier::BOLD)),
            Span::styled(d_lbl_wide, Style::default().fg(theme::TEXT_SECONDARY)),
        ];
        if item.has_user_marking() {
            row1.push(Span::styled("[u]", Style::default().fg(theme::CYAN_BRIGHT).add_modifier(Modifier::BOLD)));
            row1.push(Span::styled(" Revert ", Style::default().fg(theme::TEXT_SECONDARY)));
        }
        row1.push(Span::styled("[a]", Style::default().fg(theme::INDIGO).add_modifier(Modifier::BOLD)));
        row1.push(Span::styled(" AI", Style::default().fg(theme::TEXT_SECONDARY)));

        vec![
            Line::from(row1),
            Line::from(vec![
                Span::styled("[x]", Style::default().fg(theme::CYAN_BRIGHT).add_modifier(Modifier::BOLD)),
                Span::styled(" Item ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled("[e]", Style::default().fg(theme::CYAN).add_modifier(Modifier::BOLD)),
                Span::styled(" List ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled("[E]", Style::default().fg(theme::AMBER).add_modifier(Modifier::BOLD)),
                Span::styled(" All ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled("[Enter]", Style::default().fg(theme::CYAN_BRIGHT).add_modifier(Modifier::BOLD)),
                Span::styled(" Modal", Style::default().fg(theme::TEXT_SECONDARY)),
            ]),
        ]
    } else {
        vec![
            Line::from(vec![
                Span::styled("[v]", Style::default().fg(theme::EMERALD).add_modifier(Modifier::BOLD)),
                Span::styled(v_lbl_short, Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled("[f]", Style::default().fg(theme::CRIMSON).add_modifier(Modifier::BOLD)),
                Span::styled(f_lbl_short, Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled("[d]", Style::default().fg(theme::AMBER).add_modifier(Modifier::BOLD)),
                Span::styled(d_lbl_short, Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled("[u]", Style::default().fg(theme::CYAN_BRIGHT).add_modifier(Modifier::BOLD)),
                Span::styled("Rev ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled("[a]", Style::default().fg(theme::INDIGO).add_modifier(Modifier::BOLD)),
                Span::styled("AI", Style::default().fg(theme::TEXT_SECONDARY)),
            ]),
            Line::from(vec![
                Span::styled("[x]", Style::default().fg(theme::CYAN_BRIGHT).add_modifier(Modifier::BOLD)),
                Span::styled(" Item ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled("[e]", Style::default().fg(theme::CYAN).add_modifier(Modifier::BOLD)),
                Span::styled(" List ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled("[E]", Style::default().fg(theme::AMBER).add_modifier(Modifier::BOLD)),
                Span::styled(" All", Style::default().fg(theme::TEXT_SECONDARY)),
            ]),
        ]
    };
    frame.render_widget(
        Paragraph::new(actions).style(Style::default().bg(theme::BG_SURFACE_ALT)),
        chunks[1],
    );
}

// ---------------------------------------------------------------------------
// Tab [3] Origins & Tab [4] Destinations (65% Table / 35% Endpoint Inspector)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub fn render_endpoints_view(
    frame: &mut Frame,
    area: Rect,
    title: &str,
    endpoints: &[EndpointRecord],
    sort: EndpointSort,
    query: &str,
    lock: ScrollLockIndicator,
    table_state: &mut TableState,
) -> Rect {
    let rows = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(6)])
        .split(area);

    let indices = filtered_endpoint_indices(endpoints, sort, query);
    let selected_pos = clamp_table_selection(table_state, indices.len());
    let selected_ep = selected_pos.map(|pos| &endpoints[indices[pos]]);

    render_endpoint_toolbar(
        frame,
        rows[0],
        title,
        sort,
        query,
        lock,
        indices.len(),
        endpoints.len(),
    );

    let split = Layout::default()
        .direction(LayoutDirection::Horizontal)
        .constraints([Constraint::Percentage(65), Constraint::Percentage(35)])
        .split(rows[1]);

    let table_body_area =
        render_endpoint_table(frame, split[0], title, endpoints, &indices, lock, table_state);
    render_endpoint_inspector(frame, split[1], selected_ep);

    table_body_area
}

#[allow(clippy::too_many_arguments)]
fn render_endpoint_toolbar(
    frame: &mut Frame,
    area: Rect,
    title: &str,
    sort: EndpointSort,
    query: &str,
    lock: ScrollLockIndicator,
    shown: usize,
    total: usize,
) {
    let mut spans = vec![
        Span::styled(
            format!(" {}  │  ", title),
            Style::default()
                .fg(theme::TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("[s] Sort: ", Style::default().fg(theme::CYAN_BRIGHT)),
    ];

    for (i, s) in [
        EndpointSort::Risk,
        EndpointSort::Bytes,
        EndpointSort::Errors,
        EndpointSort::Recent,
    ]
    .iter()
    .enumerate()
    {
        if i > 0 {
            spans.push(Span::styled("│", Style::default().fg(theme::BORDER_DIM)));
        }
        let style = if *s == sort {
            Style::default()
                .fg(theme::BG_APP)
                .bg(theme::CYAN)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme::TEXT_SECONDARY)
        };
        spans.push(Span::styled(format!(" {} ", s.label()), style));
    }

    if !query.is_empty() {
        spans.push(Span::styled("  [/] ", Style::default().fg(theme::AMBER)));
        spans.push(Span::styled(
            format!(" \"{}\" ", theme::truncate(query, 18)),
            Style::default()
                .fg(theme::AMBER)
                .bg(theme::AMBER_BG)
                .add_modifier(Modifier::BOLD),
        ));
    }

    let right_text = format!(" {}/{} endpoints ", shown, total);
    if lock.locked {
        let used_w: usize = spans.iter().map(|s| s.content.chars().count()).sum();
        let avail_left = (area.width as usize).saturating_sub(right_text.len());
        let full_badge = format_lock_badge(lock.new_items, false);
        let compact_badge = format_lock_badge(lock.new_items, true);
        if used_w + 2 + full_badge.chars().count() <= avail_left {
            spans.push(Span::raw("  "));
            spans.push(lock_badge_span(full_badge));
        } else if used_w + 2 + compact_badge.chars().count() <= avail_left {
            spans.push(Span::raw("  "));
            spans.push(lock_badge_span(compact_badge));
        }
    }

    let cols = Layout::default()
        .direction(LayoutDirection::Horizontal)
        .constraints([
            Constraint::Min(20),
            Constraint::Length(right_text.len() as u16),
        ])
        .split(area);

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(Style::default().bg(theme::BG_SURFACE_ALT)),
        cols[0],
    );
    frame.render_widget(
        Paragraph::new(Span::styled(
            right_text,
            Style::default().fg(theme::TEXT_MUTED),
        ))
        .alignment(Alignment::Right)
        .style(Style::default().bg(theme::BG_SURFACE_ALT)),
        cols[1],
    );
}

fn render_endpoint_table(
    frame: &mut Frame,
    area: Rect,
    title: &str,
    endpoints: &[EndpointRecord],
    indices: &[usize],
    lock: ScrollLockIndicator,
    table_state: &mut TableState,
) -> Rect {
    let block_title = if lock.locked {
        let full_badge = format_lock_badge(lock.new_items, false);
        let compact_badge = format_lock_badge(lock.new_items, true);
        let budget = area.width.saturating_sub(2) as usize;
        let full_title_len = title.chars().count() + 1;
        let short_title = title.split_whitespace().next().unwrap_or(title);
        let short_title_len = short_title.chars().count() + 1;

        let (label, badge) = if 3 + full_title_len + full_badge.chars().count() + 1 <= budget {
            (format!("{} ", title), full_badge)
        } else if 3 + short_title_len + full_badge.chars().count() + 1 <= budget {
            (format!("{} ", short_title), full_badge)
        } else {
            (format!("{} ", short_title), compact_badge)
        };
        Line::from(vec![
            Span::styled(" @ ", Style::default().fg(theme::TEXT_BRIGHT)),
            Span::styled(
                label,
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
            lock_badge_span(badge),
            Span::raw(" "),
        ])
    } else {
        Line::from(vec![
            Span::styled(" @ ", Style::default().fg(theme::CYAN_BRIGHT)),
            Span::styled(
                format!("{} ", title),
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        ])
    };
    let block = table_panel_block(block_title, lock.locked);
    let inner = block.inner(area);

    if indices.is_empty() {
        let empty = Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                "No endpoints catalogued matching filter.",
                Style::default().fg(theme::TEXT_SECONDARY),
            )),
        ])
        .alignment(Alignment::Center)
        .block(block);
        frame.render_widget(empty, area);
        return Rect::default();
    }

    let wide = inner.width >= 88;

    let rows: Vec<Row> = indices
        .iter()
        .enumerate()
        .map(|(row_idx, &ep_idx)| {
            let ep = &endpoints[ep_idx];
            let host = ep.primary_hostname().unwrap_or("—");
            let err_cell = if ep.error_count > 0 {
                Cell::from(Span::styled(
                    format!("{}", ep.error_count),
                    Style::default()
                        .fg(theme::CRIMSON)
                        .add_modifier(Modifier::BOLD),
                ))
            } else {
                Cell::from(Span::styled("0", Style::default().fg(theme::TEXT_MUTED)))
            };

            let ip_style = match ep.verdict {
                TrustVerdict::Threat => Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
                TrustVerdict::Dismissed => Style::default().fg(theme::TEXT_MUTED),
                _ => Style::default().fg(theme::TEXT_PRIMARY),
            };
            let host_style = if ep.primary_hostname().is_some() {
                Style::default().fg(theme::CYAN_BRIGHT)
            } else {
                Style::default().fg(theme::TEXT_MUTED)
            };

            if wide {
                let ports: String = ep
                    .ports_seen
                    .iter()
                    .take(3)
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                let procs: String = ep
                    .processes
                    .iter()
                    .take(2)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(",");
                let traffic = format!(
                    "{}/{}",
                    theme::format_bytes(ep.bytes_in),
                    theme::format_bytes(ep.bytes_out)
                );

                Row::new(vec![
                    Cell::from(ep.ip.to_string()).style(ip_style),
                    Cell::from(theme::truncate(host, 18)).style(host_style),
                    Cell::from(theme::scope_span(ep.scope)),
                    Cell::from(theme::verdict_badge_compact(ep.verdict)),
                    Cell::from(theme::risk_bar(ep.risk_score, 3)),
                    Cell::from(theme::truncate(&ports, 6))
                        .style(Style::default().fg(theme::TEXT_SECONDARY)),
                    Cell::from(theme::truncate(
                        if procs.is_empty() { "—" } else { &procs },
                        9,
                    ))
                    .style(Style::default().fg(if procs.is_empty() {
                        theme::TEXT_MUTED
                    } else {
                        theme::EMERALD
                    })),
                    Cell::from(theme::truncate(&traffic, 11))
                        .style(Style::default().fg(theme::TEXT_SECONDARY)),
                    err_cell,
                ])
                .style(theme::zebra_row_style(row_idx))
            } else {
                Row::new(vec![
                    Cell::from(ep.ip.to_string()).style(ip_style),
                    Cell::from(theme::truncate(host, 15)).style(host_style),
                    Cell::from(theme::verdict_badge_compact(ep.verdict)),
                    Cell::from(Span::styled(
                        format!("{:>3}", ep.risk_score),
                        Style::default()
                            .fg(theme::risk_color(ep.risk_score))
                            .add_modifier(Modifier::BOLD),
                    )),
                    Cell::from(theme::format_bytes(ep.total_bytes()))
                        .style(Style::default().fg(theme::TEXT_SECONDARY)),
                    err_cell,
                ])
                .style(theme::zebra_row_style(row_idx))
            }
        })
        .collect();

    let (header, widths) = if wide {
        (
            theme::table_header(&[
                "IP",
                "Hostname / SNI",
                "Scope",
                "Verdict",
                "Risk",
                "Ports",
                "Procs",
                "In/Out",
                "Err",
            ]),
            vec![
                Constraint::Length(15),
                Constraint::Min(12),
                Constraint::Length(6),
                Constraint::Length(10),
                Constraint::Length(7),
                Constraint::Length(6),
                Constraint::Length(9),
                Constraint::Length(11),
                Constraint::Length(3),
            ],
        )
    } else {
        (
            theme::table_header(&["IP", "Hostname", "Verdict", "Risk", "Bytes", "Err"]),
            vec![
                Constraint::Length(15),
                Constraint::Min(10),
                Constraint::Length(10),
                Constraint::Length(4),
                Constraint::Length(8),
                Constraint::Length(3),
            ],
        )
    };

    let table = Table::new(rows, widths)
        .header(header)
        .block(block)
        .row_highlight_style(theme::row_highlight_style())
        .highlight_symbol("> ")
        .column_spacing(1);

    frame.render_stateful_widget(table, area, table_state);
    render_table_scrollbar(
        frame,
        area,
        indices.len(),
        table_state.selected().unwrap_or(0),
        lock.locked,
    );

    Rect {
        x: inner.x,
        y: inner.y.saturating_add(1),
        width: inner.width,
        height: inner.height.saturating_sub(1),
    }
}

fn render_endpoint_inspector(frame: &mut Frame, area: Rect, ep: Option<&EndpointRecord>) {
    let border_color = ep
        .map(|e| theme::verdict_color(e.verdict))
        .unwrap_or(theme::BORDER_DIM);

    let icon_fg = if border_color == theme::CRIMSON || border_color == theme::ORANGE {
        theme::TEXT_BRIGHT
    } else {
        theme::CYAN_BRIGHT
    };

    let block = theme::accented_block(
        Line::from(vec![
            Span::styled(" > ", Style::default().fg(icon_fg)),
            Span::styled(
                "Endpoint Inspector ",
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        border_color,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let Some(ep) = ep else {
        let empty = Paragraph::new("\nSelect an endpoint to view profile.")
            .style(Style::default().fg(theme::TEXT_MUTED))
            .alignment(Alignment::Center);
        frame.render_widget(empty, inner);
        return;
    };

    let mut lines: Vec<Line> = Vec::new();
    let mut header = vec![theme::verdict_badge(ep.verdict), Span::raw(" ")];
    header.extend(theme::risk_bar_spans(ep.risk_score, 8));
    lines.push(Line::from(header));

    if ep.user_verified {
        lines.push(Line::from(Span::styled(
            "[OK] User-Verified Allowlisted",
            Style::default()
                .fg(theme::EMERALD)
                .add_modifier(Modifier::BOLD),
        )));
    }
    lines.push(Line::from(""));

    lines.push(Line::from(vec![
        Span::styled("IP      ", Style::default().fg(theme::TEXT_SECONDARY)),
        Span::styled(
            ep.ip.to_string(),
            Style::default()
                .fg(theme::TEXT_BRIGHT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        theme::scope_span(ep.scope),
    ]));

    let hostnames = if ep.hostnames.is_empty() {
        "(unresolved)".to_string()
    } else {
        ep.hostnames.iter().cloned().collect::<Vec<_>>().join(", ")
    };
    lines.push(Line::from(vec![
        Span::styled("Hosts   ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(hostnames, Style::default().fg(theme::CYAN_BRIGHT)),
    ]));

    let protos = if ep.protocols.is_empty() {
        "—".to_string()
    } else {
        ep.protocols
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    lines.push(Line::from(vec![
        Span::styled("Protos  ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(protos, Style::default().fg(theme::INDIGO)),
    ]));

    let ports = if ep.ports_seen.is_empty() {
        "—".to_string()
    } else {
        ep.ports_seen
            .iter()
            .take(12)
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    lines.push(Line::from(vec![
        Span::styled("Ports   ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(ports, Style::default().fg(theme::TEXT_SECONDARY)),
    ]));

    let procs = if ep.processes.is_empty() {
        "(none attributed)".to_string()
    } else {
        ep.processes.iter().cloned().collect::<Vec<_>>().join(", ")
    };
    lines.push(Line::from(vec![
        Span::styled("Procs   ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(procs, Style::default().fg(theme::EMERALD)),
    ]));

    for path in ep.process_paths.iter().take(2) {
        lines.push(Line::from(vec![
            Span::styled("Path    ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(path.clone(), Style::default().fg(theme::TEXT_MUTED)),
        ]));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("RX      ", Style::default().fg(theme::CYAN)),
        Span::styled(
            format!(
                "{} ({} pkts)",
                theme::format_bytes(ep.bytes_in),
                theme::format_count(ep.packets_in)
            ),
            Style::default().fg(theme::TEXT_PRIMARY),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled("TX      ", Style::default().fg(theme::EMERALD)),
        Span::styled(
            format!(
                "{} ({} pkts)",
                theme::format_bytes(ep.bytes_out),
                theme::format_count(ep.packets_out)
            ),
            Style::default().fg(theme::TEXT_PRIMARY),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled("Flows   ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(format!("{}   ", ep.flow_count), Style::default().fg(theme::TEXT_PRIMARY)),
        Span::styled("Errors ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(
            format!("{}", ep.error_count),
            Style::default().fg(if ep.error_count > 0 {
                theme::CRIMSON
            } else {
                theme::TEXT_MUTED
            }),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled("Seen    ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(
            format!(
                "{} -> {}",
                theme::format_hms(ep.first_seen),
                theme::format_hms(ep.last_seen)
            ),
            Style::default().fg(theme::TEXT_SECONDARY),
        ),
    ]));

    if ep.ai_category.is_some() || ep.ai_summary.is_some() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "── AI Intelligence ──",
            Style::default()
                .fg(theme::INDIGO)
                .add_modifier(Modifier::BOLD),
        )));
        if let Some(cat) = &ep.ai_category {
            lines.push(Line::from(vec![
                Span::styled("Category: ", Style::default().fg(theme::TEXT_MUTED)),
                Span::styled(cat.clone(), Style::default().fg(theme::CYAN_BRIGHT)),
            ]));
        }
        if let Some(sum) = &ep.ai_summary {
            lines.push(Line::from(Span::styled(
                sum.clone(),
                Style::default().fg(theme::TEXT_PRIMARY),
            )));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("[v]", Style::default().fg(theme::EMERALD).add_modifier(Modifier::BOLD)),
        Span::styled(
            if ep.user_verified { " Unverify " } else { " Verify " },
            Style::default().fg(theme::TEXT_SECONDARY),
        ),
        Span::styled("[f]", Style::default().fg(theme::CRIMSON).add_modifier(Modifier::BOLD)),
        Span::styled(
            if ep.verdict == TrustVerdict::Threat { " Unflag " } else { " Flag " },
            Style::default().fg(theme::TEXT_SECONDARY),
        ),
        Span::styled("[u]", Style::default().fg(theme::CYAN_BRIGHT).add_modifier(Modifier::BOLD)),
        Span::styled(" Revert", Style::default().fg(theme::TEXT_SECONDARY)),
    ]));
    lines.push(Line::from(vec![
        Span::styled("[Enter]", Style::default().fg(theme::CYAN_BRIGHT).add_modifier(Modifier::BOLD)),
        Span::styled(" Modal ", Style::default().fg(theme::TEXT_SECONDARY)),
        Span::styled("[x]", Style::default().fg(theme::CYAN_BRIGHT).add_modifier(Modifier::BOLD)),
        Span::styled(" Item ", Style::default().fg(theme::TEXT_SECONDARY)),
        Span::styled("[e]", Style::default().fg(theme::CYAN).add_modifier(Modifier::BOLD)),
        Span::styled(" List", Style::default().fg(theme::TEXT_SECONDARY)),
    ]));

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

// ---------------------------------------------------------------------------
// Tab [5]: Errors Catalog (Top Summary Strip + Main Table)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub fn render_errors_view(
    frame: &mut Frame,
    area: Rect,
    snapshot: &AppSnapshot,
    errors: &[NetworkError],
    query: &str,
    lock: ScrollLockIndicator,
    table_state: &mut TableState,
) -> Rect {
    let rows = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(6)])
        .split(area);

    render_error_summary_strip(frame, rows[0], snapshot, query);

    let indices = filtered_error_indices(errors, query);
    clamp_table_selection(table_state, indices.len());

    render_errors_table(frame, rows[1], errors, &indices, lock, table_state)
}

fn render_error_summary_strip(
    frame: &mut Frame,
    area: Rect,
    snapshot: &AppSnapshot,
    query: &str,
) {
    let count_of = |kinds: &[ErrorKind]| -> u64 {
        kinds
            .iter()
            .map(|k| snapshot.error_counts_by_kind.get(k).copied().unwrap_or(0))
            .sum()
    };

    let tcp_rst = count_of(&[ErrorKind::TcpReset, ErrorKind::TcpFailedConnect]);
    let dns_err = count_of(&[
        ErrorKind::DnsNxdomain,
        ErrorKind::DnsServfail,
        ErrorKind::DnsRefused,
        ErrorKind::DnsFormatError,
    ]);
    let icmp_err = count_of(&[
        ErrorKind::IcmpUnreachable,
        ErrorKind::IcmpTimeExceeded,
        ErrorKind::IcmpParamProblem,
    ]);
    let http_err = count_of(&[ErrorKind::HttpClientError, ErrorKind::HttpServerError]);
    let scan_err = count_of(&[
        ErrorKind::PortScanDetected,
        ErrorKind::TcpFlagAnomaly,
        ErrorKind::MalformedPacket,
    ]);
    let mib_err = count_of(&[ErrorKind::InterfaceDiscard, ErrorKind::KernelMibError]);

    let chip = |label: &str, count: u64, active_fg: Color, active_bg: Color| -> Vec<Span<'static>> {
        if count > 0 {
            vec![
                Span::styled(
                    format!(" {} ", label),
                    Style::default().fg(active_fg).bg(active_bg),
                ),
                Span::styled(
                    format!("{} ", count),
                    Style::default()
                        .fg(active_fg)
                        .bg(active_bg)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(" "),
            ]
        } else {
            vec![
                Span::styled(
                    format!(" {}: 0 ", label),
                    Style::default().fg(theme::TEXT_MUTED).bg(theme::BG_SURFACE_ALT),
                ),
                Span::raw(" "),
            ]
        }
    };

    let mut spans: Vec<Span<'static>> = Vec::new();
    spans.extend(chip("TCP RST", tcp_rst, theme::ORANGE, theme::ORANGE_BG));
    spans.extend(chip("DNS NXDOMAIN", dns_err, theme::AMBER, theme::AMBER_BG));
    spans.extend(chip("ICMP Unreach", icmp_err, theme::MAGENTA, theme::MAGENTA_BG));
    spans.extend(chip("HTTP 4xx/5xx", http_err, theme::CYAN_BRIGHT, theme::CYAN_BG));
    spans.extend(chip("Scan Anomaly", scan_err, theme::CRIMSON, theme::CRIMSON_BG));
    spans.extend(chip("MIB/NIC", mib_err, theme::ORANGE, theme::ORANGE_BG));

    if !query.is_empty() {
        spans.push(Span::styled(
            format!(" [/ \"{}\"] ", theme::truncate(query, 14)),
            Style::default().fg(theme::AMBER).bg(theme::AMBER_BG),
        ));
    }

    let (summary_title_bg, summary_icon_fg) = if snapshot.total_errors > 0 {
        (theme::BG_TITLE_WARN, theme::TEXT_BRIGHT)
    } else {
        (theme::BG_TITLE_PRIMARY, theme::EMERALD)
    };
    let block = Block::default()
        .title(theme::solid_title_line(
            Line::from(vec![
                Span::styled(" ! ", Style::default().fg(summary_icon_fg)),
                Span::styled(
                    format!("Error Category Summary (Total: {}) ", snapshot.total_errors),
                    Style::default()
                        .fg(theme::TEXT_BRIGHT)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            summary_title_bg,
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(if snapshot.total_errors > 0 {
            theme::AMBER
        } else {
            theme::BORDER_DIM
        }))
        .style(Style::default().bg(theme::BG_SURFACE).fg(theme::TEXT_PRIMARY));

    frame.render_widget(Paragraph::new(Line::from(spans)).block(block), area);
}

fn render_errors_table(
    frame: &mut Frame,
    area: Rect,
    errors: &[NetworkError],
    indices: &[usize],
    lock: ScrollLockIndicator,
    table_state: &mut TableState,
) -> Rect {
    let title = if lock.locked {
        let full_badge = format_lock_badge(lock.new_items, false);
        let compact_badge = format_lock_badge(lock.new_items, true);
        let label = format!("Network Errors Catalog ({} shown) ", indices.len());
        let budget = area.width.saturating_sub(2) as usize;
        let badge = if 3 + label.chars().count() + full_badge.chars().count() + 1 <= budget {
            full_badge
        } else {
            compact_badge
        };
        Line::from(vec![
            Span::styled(" ! ", Style::default().fg(theme::TEXT_BRIGHT)),
            Span::styled(
                label,
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
            lock_badge_span(badge),
            Span::raw(" "),
        ])
    } else {
        Line::from(vec![
            Span::styled(" ! ", Style::default().fg(theme::AMBER)),
            Span::styled(
                format!("Network Errors Catalog ({} shown) ", indices.len()),
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        ])
    };
    let block = table_panel_block(title, lock.locked);
    let inner = block.inner(area);

    if indices.is_empty() {
        let empty = Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                "[OK] No network errors recorded.",
                Style::default()
                    .fg(theme::EMERALD)
                    .add_modifier(Modifier::BOLD),
            )),
        ])
        .alignment(Alignment::Center)
        .block(block);
        frame.render_widget(empty, area);
        return Rect::default();
    }

    let wide = inner.width >= 100;

    let rows: Vec<Row> = indices
        .iter()
        .enumerate()
        .map(|(row_idx, &err_idx)| {
            let err = &errors[err_idx];
            let src = match (err.src_ip, err.src_port) {
                (Some(ip), Some(p)) if p > 0 => format!("{}:{}", ip, p),
                (Some(ip), _) => ip.to_string(),
                _ => "local".to_string(),
            };
            let dst = match (err.dst_ip, err.dst_port) {
                (Some(ip), Some(p)) if p > 0 => format!("{}:{}", ip, p),
                (Some(ip), _) => ip.to_string(),
                _ => "—".to_string(),
            };
            let domain = err.domain.as_deref().unwrap_or("—");
            let proc_name = err
                .process
                .as_ref()
                .map(|p| p.name.as_str())
                .unwrap_or("—");

            let detail_style = match err.severity {
                Severity::Critical | Severity::High => Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
                Severity::Medium => Style::default().fg(theme::TEXT_PRIMARY),
                Severity::Low => Style::default().fg(theme::TEXT_SECONDARY),
                Severity::Info => Style::default().fg(theme::TEXT_MUTED),
            };

            let flow_line = format_flow_line(
                &src,
                &dst,
                None,
                Direction::Outbound,
                if wide { 30 } else { 20 },
                err.severity >= Severity::High,
                err.severity == Severity::Info,
            );
            let kind_style = error_kind_style(err.kind);

            Row::new(vec![
                Cell::from(theme::format_hms(err.timestamp))
                    .style(Style::default().fg(theme::TEXT_MUTED)),
                Cell::from(theme::severity_badge(err.severity)),
                Cell::from(err.kind.to_string()).style(kind_style),
                Cell::from(flow_line),
                Cell::from(theme::truncate(domain, if wide { 18 } else { 12 })).style(
                    Style::default().fg(if err.domain.is_some() {
                        theme::CYAN_BRIGHT
                    } else {
                        theme::TEXT_MUTED
                    }),
                ),
                Cell::from(theme::truncate(proc_name, if wide { 13 } else { 10 })).style(
                    Style::default().fg(if err.process.is_some() {
                        theme::EMERALD
                    } else {
                        theme::TEXT_MUTED
                    }),
                ),
                Cell::from(err.detail.clone()).style(detail_style),
            ])
            .style(theme::zebra_row_style(row_idx))
        })
        .collect();

    let widths = if wide {
        vec![
            Constraint::Length(8),
            Constraint::Length(6),
            Constraint::Length(13),
            Constraint::Length(30),
            Constraint::Length(18),
            Constraint::Length(13),
            Constraint::Min(20),
        ]
    } else {
        vec![
            Constraint::Length(8),
            Constraint::Length(6),
            Constraint::Length(12),
            Constraint::Length(20),
            Constraint::Length(12),
            Constraint::Length(10),
            Constraint::Min(14),
        ]
    };

    let table = Table::new(rows, widths)
        .header(theme::table_header(&[
            "Time",
            "Sev",
            "Kind",
            "Origin -> Destination",
            "Domain",
            "Process",
            "Detail",
        ]))
        .block(block)
        .row_highlight_style(theme::row_highlight_style())
        .highlight_symbol("> ")
        .column_spacing(1);

    frame.render_stateful_widget(table, area, table_state);
    render_table_scrollbar(
        frame,
        area,
        indices.len(),
        table_state.selected().unwrap_or(0),
        lock.locked,
    );

    Rect {
        x: inner.x,
        y: inner.y.saturating_add(1),
        width: inner.width,
        height: inner.height.saturating_sub(1),
    }
}

// ---------------------------------------------------------------------------
// Tab [6]: Live Stream (Pause/Resume + Promote [p])
// ---------------------------------------------------------------------------

pub fn render_live_stream(
    frame: &mut Frame,
    area: Rect,
    events: &[TrafficEvent],
    freeze_mode: StreamFreezeMode,
    query: &str,
    table_state: &mut TableState,
) -> Rect {
    let rows = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(6)])
        .split(area);

    let indices = filtered_stream_indices(events, query);
    clamp_table_selection(table_state, indices.len());

    render_stream_toolbar(frame, rows[0], events, &indices, freeze_mode, query);
    render_stream_table(frame, rows[1], events, &indices, freeze_mode, table_state)
}

fn render_stream_toolbar(
    frame: &mut Frame,
    area: Rect,
    events: &[TrafficEvent],
    indices: &[usize],
    freeze_mode: StreamFreezeMode,
    query: &str,
) {
    let shown = indices.len();
    let total = events.len();
    let mut in_count = 0usize;
    let mut out_count = 0usize;
    let mut rst_count = 0usize;
    for &idx in indices {
        let ev = &events[idx];
        match ev.direction {
            Direction::Inbound => in_count += 1,
            Direction::Outbound => out_count += 1,
            _ => {}
        }
        if ev
            .tcp_flags
            .as_deref()
            .map(|f| f.contains("RST"))
            .unwrap_or(false)
        {
            rst_count += 1;
        }
    }

    let (status_pill, space_label) = match freeze_mode {
        StreamFreezeMode::Live => (
            Span::styled(
                " ● LIVE ",
                Style::default()
                    .fg(theme::EMERALD)
                    .bg(theme::EMERALD_BG)
                    .add_modifier(Modifier::BOLD),
            ),
            "Pause",
        ),
        StreamFreezeMode::ScrollLocked { new_events } => {
            let text = if new_events > 0 {
                format!(" SCROLL LOCKED (+{} new) ", new_events)
            } else {
                " SCROLL LOCKED ".to_string()
            };
            (lock_badge_span(text), "Live")
        }
        StreamFreezeMode::ManualPaused { new_events } => {
            let text = if new_events > 0 {
                format!(" || PAUSED (+{} new) ", new_events)
            } else {
                " || PAUSED ".to_string()
            };
            (lock_badge_span(text), "Resume")
        }
    };

    let mut spans = vec![
        Span::raw(" "),
        status_pill,
        Span::styled(
            match freeze_mode {
                StreamFreezeMode::ScrollLocked { .. } => "  [Space/g] ",
                _ => "  [Space] ",
            },
            Style::default().fg(theme::CYAN_BRIGHT),
        ),
        Span::styled(space_label, Style::default().fg(theme::TEXT_SECONDARY)),
        Span::styled("  [p] ", Style::default().fg(theme::MAGENTA).add_modifier(Modifier::BOLD)),
        Span::styled("Promote", Style::default().fg(theme::TEXT_SECONDARY)),
    ];

    if area.width >= 96 {
        spans.push(Span::styled(" │ ", Style::default().fg(theme::BORDER_DIM)));
        spans.push(Span::styled(
            format!(" IN {} ", in_count),
            Style::default()
                .fg(theme::CYAN_BRIGHT)
                .bg(theme::CYAN_BG)
                .add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::raw(" "));
        spans.push(Span::styled(
            format!(" OUT {} ", out_count),
            Style::default()
                .fg(theme::EMERALD)
                .bg(theme::EMERALD_BG)
                .add_modifier(Modifier::BOLD),
        ));
        if rst_count > 0 {
            spans.push(Span::raw(" "));
            spans.push(Span::styled(
                format!(" RST {} ", rst_count),
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .bg(theme::BG_TITLE_ALERT)
                    .add_modifier(Modifier::BOLD),
            ));
        }
    }

    if !query.is_empty() {
        spans.push(Span::styled("  [/] ", Style::default().fg(theme::AMBER)));
        spans.push(Span::styled(
            format!(" \"{}\" ", theme::truncate(query, 18)),
            Style::default()
                .fg(theme::AMBER)
                .bg(theme::AMBER_BG)
                .add_modifier(Modifier::BOLD),
        ));
    }

    let right_text = format!(" {}/{} events ", shown, total);
    let cols = Layout::default()
        .direction(LayoutDirection::Horizontal)
        .constraints([
            Constraint::Min(20),
            Constraint::Length(right_text.len() as u16),
        ])
        .split(area);

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(Style::default().bg(theme::BG_SURFACE_ALT)),
        cols[0],
    );
    frame.render_widget(
        Paragraph::new(Span::styled(
            right_text,
            Style::default().fg(theme::TEXT_MUTED),
        ))
        .alignment(Alignment::Right)
        .style(Style::default().bg(theme::BG_SURFACE_ALT)),
        cols[1],
    );
}

fn render_stream_table(
    frame: &mut Frame,
    area: Rect,
    events: &[TrafficEvent],
    indices: &[usize],
    freeze_mode: StreamFreezeMode,
    table_state: &mut TableState,
) -> Rect {
    let frozen = freeze_mode.is_frozen();
    let border_color = if frozen {
        theme::AMBER
    } else {
        theme::BORDER_FOCUS
    };
    let mut title_spans = vec![
        Span::styled(
            if frozen { " || " } else { " > " },
            Style::default().fg(if frozen {
                theme::TEXT_BRIGHT
            } else {
                theme::CYAN_BRIGHT
            }),
        ),
        Span::styled(
            "Live Packet & Flow Stream ",
            Style::default()
                .fg(theme::TEXT_BRIGHT)
                .add_modifier(Modifier::BOLD),
        ),
    ];
    if let StreamFreezeMode::ScrollLocked { new_events } = freeze_mode {
        title_spans.push(lock_badge_span(format_lock_badge(new_events, false)));
        title_spans.push(Span::raw(" "));
    } else if let StreamFreezeMode::ManualPaused { new_events } = freeze_mode {
        let badge = if new_events > 0 {
            format!(" PAUSED (+{} new) [Space: Live] ", new_events)
        } else {
            " PAUSED [Space: Live] ".to_string()
        };
        title_spans.push(lock_badge_span(badge));
        title_spans.push(Span::raw(" "));
    }

    let block = theme::accented_block(Line::from(title_spans), border_color);
    let inner = block.inner(area);

    if indices.is_empty() {
        let empty = Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                "Waiting for live network packets / socket observations...",
                Style::default().fg(theme::TEXT_MUTED),
            )),
        ])
        .alignment(Alignment::Center)
        .block(block);
        frame.render_widget(empty, area);
        return Rect::default();
    }

    let wide = inner.width >= 104;

    let rows: Vec<Row> = indices
        .iter()
        .enumerate()
        .map(|(row_idx, &ev_idx)| {
            let ev = &events[ev_idx];
            let src_ep = format!("{}:{}", ev.src_ip, ev.src_port);
            let dst_ep = format!("{}:{}", ev.dst_ip, ev.dst_port);
            let flags_or_state = match (&ev.tcp_flags, &ev.tcp_state) {
                (Some(f), Some(s)) => format!("{} {}", f, s),
                (Some(f), None) => f.clone(),
                (None, Some(s)) => s.clone(),
                (None, None) => "—".to_string(),
            };
            let proc_name = ev
                .process
                .as_ref()
                .map(|p| p.name.as_str())
                .unwrap_or("—");

            let is_rst = flags_or_state.contains("RST");
            let is_syn = flags_or_state.contains("SYN");
            let is_flagged_note = ev
                .note
                .as_deref()
                .map(|n| {
                    let lc = n.to_ascii_lowercase();
                    lc.contains("flag")
                        || lc.contains("anom")
                        || lc.contains("threat")
                        || lc.contains("suspicious")
                        || lc.contains("error")
                })
                .unwrap_or(false);
            let is_notable = is_rst || is_flagged_note;
            let is_local = ev.direction == Direction::Local;

            let flow_line = format_flow_line(
                &src_ep,
                &dst_ep,
                None,
                ev.direction,
                if wide { 35 } else { 24 },
                is_notable,
                is_local,
            );

            let bytes_style = if ev.bytes >= 100 * 1024 {
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD)
            } else if ev.bytes >= 1024 {
                Style::default().fg(theme::TEXT_PRIMARY)
            } else {
                Style::default().fg(theme::TEXT_MUTED)
            };

            let flag_w = if wide { 12 } else { 9 };
            let flag_text = theme::truncate(&flags_or_state, flag_w);
            let flag_cell = if is_rst {
                Cell::from(Span::styled(
                    format!(" {} ", theme::truncate(&flags_or_state, flag_w.saturating_sub(2).max(3))),
                    Style::default()
                        .fg(theme::TEXT_BRIGHT)
                        .bg(theme::BG_TITLE_ALERT)
                        .add_modifier(Modifier::BOLD),
                ))
            } else if is_syn {
                Cell::from(Span::styled(
                    format!(" {} ", theme::truncate(&flags_or_state, flag_w.saturating_sub(2).max(3))),
                    Style::default()
                        .fg(theme::CYAN_BRIGHT)
                        .bg(theme::CYAN_BG)
                        .add_modifier(Modifier::BOLD),
                ))
            } else if flags_or_state.contains("ESTAB") {
                Cell::from(Span::styled(flag_text, Style::default().fg(theme::EMERALD)))
            } else if flags_or_state.contains("FIN") || flags_or_state.contains("CLOSE") {
                Cell::from(Span::styled(flag_text, Style::default().fg(theme::AMBER)))
            } else if flags_or_state == "—" {
                Cell::from(Span::styled(flag_text, Style::default().fg(theme::TEXT_MUTED)))
            } else {
                Cell::from(Span::styled(flag_text, Style::default().fg(theme::TEXT_SECONDARY)))
            };

            let host_note_line = match (&ev.hostname, &ev.note) {
                (Some(h), Some(n)) => Line::from(vec![
                    Span::styled(h.clone(), Style::default().fg(theme::CYAN_BRIGHT)),
                    Span::styled(" • ", Style::default().fg(theme::TEXT_MUTED)),
                    Span::styled(
                        n.clone(),
                        if is_flagged_note {
                            Style::default()
                                .fg(theme::AMBER)
                                .add_modifier(Modifier::BOLD)
                        } else {
                            Style::default().fg(theme::TEXT_SECONDARY)
                        },
                    ),
                ]),
                (Some(h), None) => Line::from(Span::styled(
                    h.clone(),
                    Style::default().fg(theme::CYAN_BRIGHT),
                )),
                (None, Some(n)) => Line::from(Span::styled(
                    n.clone(),
                    if is_flagged_note {
                        Style::default()
                            .fg(theme::AMBER)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(theme::TEXT_SECONDARY)
                    },
                )),
                (None, None) => Line::from(Span::styled("—", Style::default().fg(theme::TEXT_MUTED))),
            };

            let proto_cell = if wide {
                Cell::from(theme::protocol_pill(ev.protocol))
            } else {
                Cell::from(theme::protocol_span(ev.protocol))
            };

            Row::new(vec![
                Cell::from(theme::format_hms(ev.timestamp))
                    .style(Style::default().fg(theme::TEXT_MUTED)),
                Cell::from(theme::direction_span(ev.direction)),
                proto_cell,
                Cell::from(flow_line),
                Cell::from(theme::format_bytes(ev.bytes)).style(bytes_style),
                flag_cell,
                Cell::from(theme::truncate(proc_name, if wide { 13 } else { 10 })).style(
                    if ev.process.is_some() {
                        if is_notable {
                            Style::default()
                                .fg(theme::TEXT_BRIGHT)
                                .add_modifier(Modifier::BOLD)
                        } else {
                            Style::default().fg(theme::EMERALD)
                        }
                    } else {
                        Style::default().fg(theme::TEXT_MUTED)
                    },
                ),
                Cell::from(host_note_line),
            ])
            .style(theme::zebra_row_style(row_idx))
        })
        .collect();

    let widths = if wide {
        vec![
            Constraint::Length(8),
            Constraint::Length(6),
            Constraint::Length(6),
            Constraint::Length(35),
            Constraint::Length(8),
            Constraint::Length(12),
            Constraint::Length(13),
            Constraint::Min(14),
        ]
    } else {
        vec![
            Constraint::Length(8),
            Constraint::Length(6),
            Constraint::Length(4),
            Constraint::Length(24),
            Constraint::Length(8),
            Constraint::Length(9),
            Constraint::Length(10),
            Constraint::Min(12),
        ]
    };

    let table = Table::new(rows, widths)
        .header(theme::table_header(&[
            "Time",
            "Dir",
            "Proto",
            "Origin -> Destination",
            "Bytes",
            "Flags/State",
            "Process",
            "Host / Note",
        ]))
        .block(block)
        .row_highlight_style(theme::row_highlight_style())
        .highlight_symbol("> ")
        .column_spacing(1);

    frame.render_stateful_widget(table, area, table_state);
    render_table_scrollbar(
        frame,
        area,
        indices.len(),
        table_state.selected().unwrap_or(0),
        frozen,
    );

    Rect {
        x: inner.x,
        y: inner.y.saturating_add(1),
        width: inner.width,
        height: inner.height.saturating_sub(1),
    }
}

// ---------------------------------------------------------------------------
// Shared Visual Helpers (Two-Tone Flows, Error-Kind Styles & Scrollbar)
// ---------------------------------------------------------------------------

/// Render `origin -> destination [(hostname)]` with clear two-tone visual distinction
/// emphasizing the external/target endpoint while keeping local/arrow noise recessed.
fn format_flow_line(
    src: &str,
    dst: &str,
    hostname: Option<&str>,
    direction: Direction,
    budget: usize,
    high_alert: bool,
    muted: bool,
) -> Line<'static> {
    let (src_style, dst_style) = if muted {
        (
            Style::default().fg(theme::TEXT_MUTED),
            Style::default().fg(theme::TEXT_SECONDARY),
        )
    } else if high_alert {
        match direction {
            Direction::Inbound => (
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
                Style::default().fg(theme::TEXT_SECONDARY),
            ),
            _ => (
                Style::default().fg(theme::TEXT_SECONDARY),
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        }
    } else {
        match direction {
            Direction::Inbound => (
                Style::default()
                    .fg(theme::CYAN_BRIGHT)
                    .add_modifier(Modifier::BOLD),
                Style::default().fg(theme::TEXT_SECONDARY),
            ),
            Direction::Outbound => (
                Style::default().fg(theme::TEXT_SECONDARY),
                Style::default().fg(theme::TEXT_BRIGHT),
            ),
            Direction::Local | Direction::Unknown => (
                Style::default().fg(theme::TEXT_SECONDARY),
                Style::default().fg(theme::TEXT_SECONDARY),
            ),
        }
    };

    let arrow = " -> ";
    let arrow_len = arrow.len();
    if budget <= arrow_len + 4 {
        return Line::from(Span::styled(
            theme::truncate(&format!("{}{}{}", src, arrow, dst), budget),
            dst_style,
        ));
    }

    let avail = budget.saturating_sub(arrow_len);
    let src_len = src.chars().count();
    let dst_len = dst.chars().count();
    let host_suffix = hostname
        .filter(|h| !h.is_empty())
        .map(|h| format!(" ({})", h));

    if src_len + dst_len <= avail {
        let mut spans = vec![
            Span::styled(src.to_string(), src_style),
            Span::styled(arrow, Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(dst.to_string(), dst_style),
        ];
        if let Some(host_str) = host_suffix {
            let rem = avail.saturating_sub(src_len + dst_len);
            if rem >= 5 {
                spans.push(Span::styled(
                    theme::truncate(&host_str, rem),
                    Style::default().fg(if muted {
                        theme::TEXT_MUTED
                    } else {
                        theme::CYAN_BRIGHT
                    }),
                ));
            }
        }
        Line::from(spans)
    } else {
        let dst_share = ((avail * 3) / 5).max(6).min(dst_len);
        let src_share = avail.saturating_sub(dst_share).max(4);
        Line::from(vec![
            Span::styled(theme::truncate(src, src_share), src_style),
            Span::styled(arrow, Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(theme::truncate(dst, dst_share), dst_style),
        ])
    }
}

/// Consistent color coding for error kinds matching the Error Category Summary chips.
fn error_kind_style(kind: ErrorKind) -> Style {
    match kind {
        ErrorKind::PortScanDetected | ErrorKind::TcpFlagAnomaly | ErrorKind::MalformedPacket => {
            Style::default()
                .fg(theme::CRIMSON)
                .add_modifier(Modifier::BOLD)
        }
        ErrorKind::TcpReset | ErrorKind::TcpFailedConnect => Style::default()
            .fg(theme::ORANGE)
            .add_modifier(Modifier::BOLD),
        ErrorKind::DnsNxdomain
        | ErrorKind::DnsServfail
        | ErrorKind::DnsRefused
        | ErrorKind::DnsFormatError => Style::default()
            .fg(theme::AMBER)
            .add_modifier(Modifier::BOLD),
        ErrorKind::IcmpUnreachable
        | ErrorKind::IcmpTimeExceeded
        | ErrorKind::IcmpParamProblem => Style::default()
            .fg(theme::MAGENTA)
            .add_modifier(Modifier::BOLD),
        ErrorKind::HttpClientError | ErrorKind::HttpServerError => Style::default()
            .fg(theme::CYAN_BRIGHT)
            .add_modifier(Modifier::BOLD),
        ErrorKind::InterfaceDiscard | ErrorKind::KernelMibError => {
            Style::default().fg(theme::TEXT_SECONDARY)
        }
    }
}

fn render_table_scrollbar(
    frame: &mut Frame,
    area: Rect,
    total_rows: usize,
    position: usize,
    locked: bool,
) {
    if total_rows <= 1 || area.height < 4 {
        return;
    }
    let mut sb_state = ScrollbarState::new(total_rows).position(position);
    let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
        .begin_symbol(Some("▲"))
        .end_symbol(Some("▼"))
        .track_symbol(Some("│"))
        .thumb_symbol("█")
        .style(Style::default().fg(theme::BORDER_DIM))
        .thumb_style(Style::default().fg(if locked { theme::AMBER } else { theme::CYAN }));

    frame.render_stateful_widget(
        scrollbar,
        area.inner(Margin {
            vertical: 1,
            horizontal: 0,
        }),
        &mut sb_state,
    );
}
