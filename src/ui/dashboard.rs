use std::collections::HashMap;

use chrono::{DateTime, Utc};
use ratatui::layout::{Alignment, Constraint, Direction as LayoutDirection, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Bar, BarChart, BarGroup, Block, BorderType, Borders, Cell, Gauge, List, ListItem, Paragraph,
    Row, Scrollbar, ScrollbarOrientation, ScrollbarState, Sparkline, Table,
};
use ratatui::Frame;

use crate::config::default_model_download_dir;
use crate::types::{
    AiEngineState, AppSnapshot, Protocol, QueueItem, Severity, TrustVerdict,
};
use crate::ui::theme;

/// Top-level attribution category for entries in the Home screen Activity & AI log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FeedCategory {
    /// Autonomous LLM verdicts, model readiness, and AI engine notices.
    Ai,
    /// Network errors (TCP RST, DNS NXDOMAIN, ICMP Unreachable, Port Scan, Kernel MIB).
    Error,
    /// System, capture mode, persistence, export, and operator activity events.
    Activity,
}

impl FeedCategory {
    pub fn classify_activity_source(source: &str) -> Self {
        let up = source.to_ascii_uppercase();
        if up.contains("AI") || up.contains("LLM") || up.contains("MODEL") {
            FeedCategory::Ai
        } else if up == "ERROR" || up.contains("ERR") {
            FeedCategory::Error
        } else {
            FeedCategory::Activity
        }
    }

    pub fn lane_tag(self) -> &'static str {
        match self {
            FeedCategory::Ai => " AI  ",
            FeedCategory::Error => " ERR ",
            FeedCategory::Activity => " ACT ",
        }
    }
}

/// Interactive filter for the Dashboard's Activity, Error & AI feed (cycled via `[f]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DashboardFeedFilter {
    #[default]
    All,
    AiOnly,
    ErrorsOnly,
    ActivityOnly,
}

impl DashboardFeedFilter {
    pub fn next(self) -> Self {
        match self {
            DashboardFeedFilter::All => DashboardFeedFilter::AiOnly,
            DashboardFeedFilter::AiOnly => DashboardFeedFilter::ErrorsOnly,
            DashboardFeedFilter::ErrorsOnly => DashboardFeedFilter::ActivityOnly,
            DashboardFeedFilter::ActivityOnly => DashboardFeedFilter::All,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            DashboardFeedFilter::All => "ALL",
            DashboardFeedFilter::AiOnly => "AI ONLY",
            DashboardFeedFilter::ErrorsOnly => "ERRORS",
            DashboardFeedFilter::ActivityOnly => "ACTIVITY",
        }
    }

    pub fn matches(self, cat: FeedCategory) -> bool {
        match self {
            DashboardFeedFilter::All => true,
            DashboardFeedFilter::AiOnly => cat == FeedCategory::Ai,
            DashboardFeedFilter::ErrorsOnly => cat == FeedCategory::Error,
            DashboardFeedFilter::ActivityOnly => cat == FeedCategory::Activity,
        }
    }
}

/// Unified row displayed in the Dashboard's scrollable `Recent Errors & AI Activity Feed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashboardFeedRow {
    pub timestamp: DateTime<Utc>,
    pub severity: Severity,
    pub category: FeedCategory,
    pub source: String,
    pub message: String,
}

/// Build the live reverse-chronological feed combining `activity_log` (AI + System/Capture Activity)
/// and structured `errors` with explicit attribution lanes and duplicate-error suppression.
pub fn build_dashboard_feed(snapshot: &AppSnapshot) -> Vec<DashboardFeedRow> {
    let has_structured_errors = !snapshot.errors.is_empty();
    let mut feed: Vec<DashboardFeedRow> = snapshot
        .activity_log
        .iter()
        .filter(|a| !(has_structured_errors && a.source.eq_ignore_ascii_case("ERROR")))
        .map(|a| {
            let category = FeedCategory::classify_activity_source(&a.source);
            let sub_source = if category == FeedCategory::Ai {
                if a.source.eq_ignore_ascii_case("AI-TRIAGE")
                    || a.message.starts_with("THREAT ")
                    || a.message.starts_with("SUSPICIOUS ")
                    || a.message.starts_with("UNVERIFIED ")
                    || a.message.starts_with("Auto-verified ")
                    || a.message.starts_with("Marked ")
                {
                    "TRIAGE".to_string()
                } else {
                    "ENGINE".to_string()
                }
            } else {
                a.source.clone()
            };
            DashboardFeedRow {
                timestamp: a.timestamp,
                severity: a.severity,
                category,
                source: sub_source,
                message: a.message.clone(),
            }
        })
        .collect();

    for err in snapshot.errors.iter().take(64) {
        let target = err
            .domain
            .clone()
            .or_else(|| err.dst_ip.map(|ip| ip.to_string()))
            .unwrap_or_else(|| "host".to_string());
        feed.push(DashboardFeedRow {
            timestamp: err.timestamp,
            severity: err.severity,
            category: FeedCategory::Error,
            source: err.kind.to_string(),
            message: format!("{} — {}", target, err.detail),
        });
    }

    feed.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    feed
}

/// Filter a prebuilt dashboard feed by the active attribution lane filter.
pub fn filter_dashboard_feed<'a>(
    feed: &'a [DashboardFeedRow],
    filter: DashboardFeedFilter,
) -> Vec<&'a DashboardFeedRow> {
    feed.iter()
        .filter(|row| filter.matches(row.category))
        .collect()
}

/// Count how many rows in `live` are not present in `frozen` (multiset-accurate).
pub fn count_new_feed_items(live: &[DashboardFeedRow], frozen: &[DashboardFeedRow]) -> usize {
    let mut frozen_counts: HashMap<(DateTime<Utc>, Severity, FeedCategory, &str, &str), usize> =
        HashMap::with_capacity(frozen.len());
    for row in frozen {
        *frozen_counts
            .entry((
                row.timestamp,
                row.severity,
                row.category,
                row.source.as_str(),
                row.message.as_str(),
            ))
            .or_insert(0) += 1;
    }

    let mut new_count = 0usize;
    for row in live {
        let key = (
            row.timestamp,
            row.severity,
            row.category,
            row.source.as_str(),
            row.message.as_str(),
        );
        if let Some(count) = frozen_counts.get_mut(&key) {
            if *count > 0 {
                *count -= 1;
                continue;
            }
        }
        new_count += 1;
    }
    new_count
}

/// Render Tab [1] Dashboard — KPI cards, throughput sparklines, protocol mix,
/// trust posture, priority threat queue preview, and scrollable live/locked AI/error feed.
pub fn render_dashboard(
    frame: &mut Frame,
    area: Rect,
    snapshot: &AppSnapshot,
    feed_scroll: usize,
    feed_filter: DashboardFeedFilter,
    frozen_feed: Option<&[DashboardFeedRow]>,
    new_feed_items: usize,
) -> u16 {
    if area.height < 12 || area.width < 40 {
        let msg = Paragraph::new("Terminal too small for Dashboard (min 40x12)")
            .style(Style::default().fg(theme::AMBER).bg(theme::BG_APP))
            .alignment(Alignment::Center);
        frame.render_widget(msg, area);
        return 0;
    }

    let kpi_height = if area.height >= 24 { 6 } else { 5 };
    let viz_height = if area.height >= 30 { 11 } else { 9 };

    let rows = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([
            Constraint::Length(kpi_height),
            Constraint::Length(viz_height),
            Constraint::Min(8),
        ])
        .split(area);

    render_kpi_row(frame, rows[0], snapshot);
    render_visualizations_row(frame, rows[1], snapshot);
    render_operational_row(
        frame,
        rows[2],
        snapshot,
        feed_scroll,
        feed_filter,
        frozen_feed,
        new_feed_items,
    )
}

// ---------------------------------------------------------------------------
// Row 1: 4 Equal KPI Cards
// ---------------------------------------------------------------------------

fn render_kpi_row(frame: &mut Frame, area: Rect, snapshot: &AppSnapshot) {
    let constraints = if area.width < 116 {
        [
            Constraint::Percentage(28),
            Constraint::Percentage(24),
            Constraint::Percentage(23),
            Constraint::Percentage(25),
        ]
    } else {
        [
            Constraint::Ratio(1, 4),
            Constraint::Ratio(1, 4),
            Constraint::Ratio(1, 4),
            Constraint::Ratio(1, 4),
        ]
    };

    let cols = Layout::default()
        .direction(LayoutDirection::Horizontal)
        .constraints(constraints)
        .split(area);

    render_traffic_kpi(frame, cols[0], snapshot);
    render_queue_kpi(frame, cols[1], snapshot);
    render_error_kpi(frame, cols[2], snapshot);
    render_ai_kpi(frame, cols[3], snapshot);
}

fn render_traffic_kpi(frame: &mut Frame, area: Rect, snapshot: &AppSnapshot) {
    let title_line = if area.width >= 31 {
        Line::from(vec![
            Span::styled(" ▼▲ ", Style::default().fg(theme::CYAN_BRIGHT)),
            Span::styled(
                "Traffic Volume (Session) ",
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        ])
    } else {
        Line::from(vec![Span::styled(
            " Traffic Volume (Session) ",
            Style::default()
                .fg(theme::TEXT_BRIGHT)
                .add_modifier(Modifier::BOLD),
        )])
    };

    let block = theme::accented_block(title_line, theme::CYAN);
    let inner = block.inner(area);
    let inner_w = inner.width as usize;

    let elapsed_secs = Utc::now()
        .signed_duration_since(snapshot.started_at)
        .num_seconds()
        .max(0);
    let started_hms = theme::format_local_hms(snapshot.started_at);
    let uptime_str = theme::format_duration(elapsed_secs);

    let local_summary = if snapshot.local_ips.is_empty() {
        format!("{} NIC(s) active", snapshot.interfaces.len())
    } else if snapshot.local_ips.len() == 1 {
        snapshot.local_ips[0].to_string()
    } else {
        format!(
            "{} (+{})",
            snapshot.local_ips[0],
            snapshot.local_ips.len() - 1
        )
    };

    let full_since = format!("Since {} • Up {}", started_hms, uptime_str);
    let since_line = if full_since.chars().count() <= inner_w {
        Line::from(vec![
            Span::styled("Since ", Style::default().fg(theme::TEXT_SECONDARY)),
            Span::styled(started_hms, Style::default().fg(theme::CYAN_BRIGHT)),
            Span::styled(" • Up ", Style::default().fg(theme::TEXT_SECONDARY)),
            Span::styled(
                uptime_str,
                Style::default()
                    .fg(theme::CYAN_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        ])
    } else {
        let compact_hms: String = started_hms.chars().take(5).collect();
        let compact_full = format!("Since {} • Up {}", compact_hms, uptime_str);
        if compact_full.chars().count() <= inner_w {
            Line::from(vec![
                Span::styled("Since ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled(compact_hms, Style::default().fg(theme::CYAN_BRIGHT)),
                Span::styled(" • Up ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled(
                    uptime_str,
                    Style::default()
                        .fg(theme::CYAN_BRIGHT)
                        .add_modifier(Modifier::BOLD),
                ),
            ])
        } else {
            Line::from(vec![
                Span::styled("Since ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled(
                    theme::truncate(
                        &format!("{} Up {}", compact_hms, uptime_str),
                        inner_w.saturating_sub(6),
                    ),
                    Style::default()
                        .fg(theme::CYAN_BRIGHT)
                        .add_modifier(Modifier::BOLD),
                ),
            ])
        }
    };

    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                "▼ IN  ",
                Style::default()
                    .fg(theme::CYAN_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{:<9}", theme::format_bytes(snapshot.total_bytes_in)),
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(" {} pkt", theme::format_count(snapshot.total_packets_in)),
                Style::default().fg(theme::TEXT_MUTED),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                "▲ OUT ",
                Style::default()
                    .fg(theme::EMERALD)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{:<9}", theme::format_bytes(snapshot.total_bytes_out)),
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(" {} pkt", theme::format_count(snapshot.total_packets_out)),
                Style::default().fg(theme::TEXT_MUTED),
            ),
        ]),
        since_line,
    ];

    if inner.height >= 4 {
        lines.push(Line::from(vec![
            Span::styled("NIC   ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                theme::truncate(&local_summary, inner_w.saturating_sub(6)),
                Style::default().fg(theme::TEXT_SECONDARY),
            ),
        ]));
    }

    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn render_queue_kpi(frame: &mut Frame, area: Rect, snapshot: &AppSnapshot) {
    let vc = &snapshot.verdict_counts;
    let active = vc.threat + vc.suspicious + vc.unverified + vc.pending_ai;

    let border_color = if vc.threat > 0 {
        theme::CRIMSON
    } else if vc.suspicious > 0 {
        theme::ORANGE
    } else if vc.unverified + vc.pending_ai > 0 {
        theme::AMBER
    } else {
        theme::EMERALD
    };

    let icon_fg = if border_color == theme::CRIMSON || border_color == theme::ORANGE {
        theme::TEXT_BRIGHT
    } else {
        border_color
    };

    let block = theme::accented_block(
        Line::from(vec![
            Span::styled(" ! ", Style::default().fg(icon_fg)),
            Span::styled(
                "Review Queue ",
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        border_color,
    );
    let inner = block.inner(area);

    let threat_val = if vc.threat > 0 {
        Span::styled(
            format!(" {} ", vc.threat),
            Style::default()
                .fg(theme::TEXT_BRIGHT)
                .bg(theme::BG_TITLE_ALERT)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            format!("{:<3}", vc.threat),
            Style::default().fg(theme::TEXT_MUTED),
        )
    };

    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                "THREAT ",
                Style::default()
                    .fg(if vc.threat > 0 {
                        theme::CRIMSON
                    } else {
                        theme::TEXT_MUTED
                    })
                    .add_modifier(if vc.threat > 0 {
                        Modifier::BOLD
                    } else {
                        Modifier::empty()
                    }),
            ),
            threat_val,
            Span::styled(
                " SUSPIC ",
                Style::default().fg(if vc.suspicious > 0 {
                    theme::ORANGE
                } else {
                    theme::TEXT_MUTED
                }),
            ),
            Span::styled(
                format!("{}", vc.suspicious),
                Style::default()
                    .fg(if vc.suspicious > 0 {
                        theme::TEXT_BRIGHT
                    } else {
                        theme::TEXT_MUTED
                    })
                    .add_modifier(if vc.suspicious > 0 {
                        Modifier::BOLD
                    } else {
                        Modifier::empty()
                    }),
            ),
        ]),
        Line::from(vec![
            Span::styled("UNVER  ", Style::default().fg(theme::TEXT_SECONDARY)),
            Span::styled(
                format!("{:<4}", vc.unverified),
                Style::default()
                    .fg(if vc.unverified > 0 {
                        theme::AMBER
                    } else {
                        theme::TEXT_MUTED
                    })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" PEND AI ", Style::default().fg(theme::TEXT_SECONDARY)),
            Span::styled(
                format!("{}", vc.pending_ai),
                Style::default()
                    .fg(if vc.pending_ai > 0 {
                        theme::AMBER
                    } else {
                        theme::TEXT_MUTED
                    })
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("OPEN   ", Style::default().fg(theme::TEXT_SECONDARY)),
            Span::styled(
                format!("{:<4}", active),
                Style::default()
                    .fg(if active > 0 {
                        theme::TEXT_BRIGHT
                    } else {
                        theme::EMERALD
                    })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" VERIF ", Style::default().fg(theme::TEXT_SECONDARY)),
            Span::styled(
                format!("{}", vc.verified),
                Style::default()
                    .fg(theme::EMERALD)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
    ];

    if inner.height >= 4 {
        let dism_style = if vc.dismissed > 0 {
            Style::default()
                .fg(theme::AMBER)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme::TEXT_MUTED)
        };
        lines.push(Line::from(vec![
            Span::styled("DISM   ", dism_style),
            Span::styled(format!("{:<4}", vc.dismissed), dism_style),
            Span::styled(" [2] Triage", Style::default().fg(theme::TEXT_SECONDARY)),
        ]));
    }

    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn render_error_kpi(frame: &mut Frame, area: Rect, snapshot: &AppSnapshot) {
    let total = snapshot.total_errors;
    let border_color = if total == 0 {
        theme::EMERALD
    } else if total >= 10 {
        theme::CRIMSON
    } else {
        theme::AMBER
    };

    let icon_fg = if border_color == theme::CRIMSON {
        theme::TEXT_BRIGHT
    } else {
        border_color
    };

    let block = theme::accented_block(
        Line::from(vec![
            Span::styled(" ! ", Style::default().fg(icon_fg)),
            Span::styled(
                "Error Telemetry ",
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        border_color,
    );
    let inner = block.inner(area);

    let mut ranked: Vec<_> = snapshot.error_counts_by_kind.iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(a.1));

    let status_badge = if total == 0 {
        Span::styled(
            " NOMINAL ",
            Style::default()
                .fg(theme::EMERALD)
                .bg(theme::EMERALD_BG)
                .add_modifier(Modifier::BOLD),
        )
    } else if total >= 10 {
        Span::styled(
            " ACTIVE ",
            Style::default()
                .fg(theme::TEXT_BRIGHT)
                .bg(theme::BG_TITLE_ALERT)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            " ACTIVE ",
            Style::default()
                .fg(theme::AMBER)
                .bg(theme::AMBER_BG)
                .add_modifier(Modifier::BOLD),
        )
    };

    let top_line = if let Some((kind, count)) = ranked.first() {
        Line::from(vec![
            Span::styled("TOP ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                format!(" {} ×{} ", kind, count),
                Style::default()
                    .fg(theme::ORANGE)
                    .bg(theme::ORANGE_BG)
                    .add_modifier(Modifier::BOLD),
            ),
        ])
    } else {
        Line::from(Span::styled(
            "No transport/DNS errors",
            Style::default().fg(theme::TEXT_MUTED),
        ))
    };

    let second_line = if let Some((kind, count)) = ranked.get(1) {
        Line::from(vec![
            Span::styled("2ND ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                format!("{} ×{}", kind, count),
                Style::default().fg(theme::TEXT_SECONDARY),
            ),
            Span::styled(
                format!(" ({} kinds)", ranked.len()),
                Style::default().fg(theme::TEXT_MUTED),
            ),
        ])
    } else {
        Line::from(vec![
            Span::styled("Catalog: ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                format!("{} logged", snapshot.errors.len()),
                Style::default().fg(theme::TEXT_SECONDARY),
            ),
        ])
    };

    let mut lines = vec![
        Line::from(vec![
            Span::styled("TOTAL ", Style::default().fg(theme::TEXT_SECONDARY)),
            Span::styled(
                format!("{:<5} ", theme::format_count(total)),
                Style::default()
                    .fg(if total > 0 {
                        theme::TEXT_BRIGHT
                    } else {
                        theme::EMERALD
                    })
                    .add_modifier(Modifier::BOLD),
            ),
            status_badge,
        ]),
        top_line,
        second_line,
    ];

    if inner.height >= 4 {
        lines.push(Line::from(vec![
            Span::styled("Log   ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                format!("{} entries  [5] Errors", snapshot.errors.len()),
                Style::default().fg(theme::TEXT_MUTED),
            ),
        ]));
    }

    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn truncate_path_tail(path: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let chars: Vec<char> = path.chars().collect();
    if chars.len() <= max_chars {
        return path.to_string();
    }
    if max_chars <= 2 {
        return theme::truncate(path, max_chars);
    }
    let tail: String = chars[chars.len() - (max_chars - 1)..].iter().collect();
    format!("…{}", tail)
}

fn render_ai_kpi(frame: &mut Frame, area: Rect, snapshot: &AppSnapshot) {
    let ai = &snapshot.ai_status;
    let (state_fg, state_bg) = theme::ai_state_style(ai.state);

    let border_color = match ai.state {
        AiEngineState::Downloading => theme::BORDER_FOCUS,
        AiEngineState::Assessing => theme::CYAN,
        AiEngineState::Starting => theme::AMBER,
        AiEngineState::DegradedHeuristicsOnly => theme::ORANGE,
        AiEngineState::Disabled => theme::BORDER_DIM,
        AiEngineState::ReadyIdle => theme::INDIGO,
    };

    let icon_fg = match ai.state {
        AiEngineState::Downloading | AiEngineState::Assessing | AiEngineState::Starting => {
            theme::TEXT_BRIGHT
        }
        _ => theme::CYAN_BRIGHT,
    };

    let block = theme::accented_block(
        Line::from(vec![
            Span::styled(" * ", Style::default().fg(icon_fg)),
            Span::styled(
                "Autonomous AI ",
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        border_color,
    );
    let inner = block.inner(area);
    let inner_w = inner.width as usize;

    let cache_dir_display = ai
        .model_cache_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| default_model_download_dir().to_string_lossy().to_string());

    let state_txt = format!(" {} ", ai.state);
    let model_budget = inner_w.saturating_sub(state_txt.chars().count() + 1);

    let lines = if ai.state == AiEngineState::Downloading {
        let progress = ai
            .status_detail
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Downloading GGUF model...");

        let mut out = vec![
            Line::from(vec![
                Span::styled(
                    theme::truncate(&theme::short_model_name(&ai.model_name), model_budget),
                    Style::default()
                        .fg(theme::TEXT_BRIGHT)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(" "),
                Span::styled(
                    state_txt,
                    Style::default()
                        .fg(state_fg)
                        .bg(state_bg)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(Span::styled(
                theme::truncate(progress, inner_w),
                Style::default()
                    .fg(theme::CYAN_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(vec![
                Span::styled("Dir: ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled(
                    truncate_path_tail(&cache_dir_display, inner_w.saturating_sub(5)),
                    Style::default().fg(theme::TEXT_PRIMARY),
                ),
            ]),
        ];
        if inner.height >= 4 {
            out.push(Line::from(Span::styled(
                theme::truncate(&ai.backend_label, inner_w),
                Style::default().fg(theme::TEXT_MUTED),
            )));
        }
        out
    } else {
        let third_line = if let Some(err) = &ai.last_error {
            Line::from(vec![
                Span::styled("ERR ", Style::default().fg(theme::ORANGE)),
                Span::styled(
                    theme::truncate(err, inner_w.saturating_sub(4)),
                    Style::default().fg(theme::AMBER),
                ),
            ])
        } else if ai.state == AiEngineState::Starting {
            if let Some(detail) = ai
                .status_detail
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Line::from(Span::styled(
                    theme::truncate(detail, inner_w),
                    Style::default().fg(theme::AMBER),
                ))
            } else {
                Line::from(vec![
                    Span::styled("Status ", Style::default().fg(theme::TEXT_SECONDARY)),
                    Span::styled(
                        theme::truncate(&ai.backend_label, inner_w.saturating_sub(7)),
                        Style::default().fg(theme::TEXT_MUTED),
                    ),
                ])
            }
        } else {
            Line::from(vec![
                Span::styled("Backlog ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled(
                    format!("{:<3}", ai.pending_requests),
                    Style::default()
                        .fg(if ai.pending_requests > 0 {
                            theme::CYAN_BRIGHT
                        } else {
                            theme::EMERALD
                        })
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(
                        " {}",
                        theme::truncate(&ai.backend_label, inner_w.saturating_sub(12))
                    ),
                    Style::default().fg(theme::TEXT_MUTED),
                ),
            ])
        };

        let mut out = vec![
            Line::from(vec![
                Span::styled(
                    theme::truncate(&theme::short_model_name(&ai.model_name), model_budget),
                    Style::default()
                        .fg(theme::TEXT_BRIGHT)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(" "),
                Span::styled(
                    state_txt,
                    Style::default()
                        .fg(state_fg)
                        .bg(state_bg)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("Done ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled(
                    format!("{:<5}", ai.total_assessments),
                    Style::default()
                        .fg(theme::TEXT_BRIGHT)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(" Avg ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled(
                    format!("{}ms", ai.avg_latency_ms),
                    Style::default()
                        .fg(theme::EMERALD)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            third_line,
        ];
        if inner.height >= 4 {
            out.push(Line::from(vec![
                Span::styled("Dir: ", Style::default().fg(theme::TEXT_MUTED)),
                Span::styled(
                    truncate_path_tail(&cache_dir_display, inner_w.saturating_sub(5)),
                    Style::default().fg(theme::TEXT_SECONDARY),
                ),
            ]));
        }
        out
    };

    frame.render_widget(Paragraph::new(lines).block(block), area);
}

// ---------------------------------------------------------------------------
// Row 2: Visualizations — Sparklines, Protocol Mix BarChart, Trust Posture
// ---------------------------------------------------------------------------

fn render_visualizations_row(frame: &mut Frame, area: Rect, snapshot: &AppSnapshot) {
    let cols = Layout::default()
        .direction(LayoutDirection::Horizontal)
        .constraints([
            Constraint::Percentage(38),
            Constraint::Percentage(34),
            Constraint::Percentage(28),
        ])
        .split(area);

    render_throughput_sparklines(frame, cols[0], snapshot);
    render_protocol_mix(frame, cols[1], snapshot);
    render_trust_posture(frame, cols[2], snapshot);
}

fn render_throughput_sparklines(frame: &mut Frame, area: Rect, snapshot: &AppSnapshot) {
    let block = Block::default()
        .title(theme::solid_title_line(
            Line::from(vec![
                Span::styled(" ~ ", Style::default().fg(theme::CYAN_BRIGHT)),
                Span::styled(
                    "Throughput Sparklines (Last 60s) ",
                    Style::default()
                        .fg(theme::TEXT_BRIGHT)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            theme::BG_TITLE_PRIMARY,
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(theme::BORDER_DIM))
        .style(Style::default().bg(theme::BG_SURFACE).fg(theme::TEXT_PRIMARY));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height < 4 || inner.width < 10 {
        return;
    }

    let halves = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([Constraint::Ratio(1, 2), Constraint::Ratio(1, 2)])
        .split(inner);

    render_single_sparkline(
        frame,
        halves[0],
        "▼ RX",
        &snapshot.rx_history_kbps,
        theme::CYAN,
    );
    render_single_sparkline(
        frame,
        halves[1],
        "▲ TX",
        &snapshot.tx_history_kbps,
        theme::EMERALD,
    );
}

fn render_single_sparkline(
    frame: &mut Frame,
    area: Rect,
    label: &str,
    history: &[u64],
    color: Color,
) {
    if area.height < 2 {
        return;
    }
    let chunks = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(area);

    let current = history.last().copied().unwrap_or(0);
    let peak = history.iter().copied().max().unwrap_or(0);

    let header = Line::from(vec![
        Span::styled(
            format!(" {} ", label),
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        ),
        Span::styled("cur ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(
            format!("{:<9}", theme::format_rate_kbps(current)),
            Style::default()
                .fg(theme::TEXT_BRIGHT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" peak ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled(theme::format_rate_kbps(peak), Style::default().fg(color)),
    ]);
    frame.render_widget(Paragraph::new(header), chunks[0]);

    let width = chunks[1].width as usize;
    let slice = if history.is_empty() {
        &[0u64][..]
    } else if history.len() > width && width > 0 {
        &history[history.len() - width..]
    } else {
        history
    };
    let max_val = peak.max(1);

    let sparkline = Sparkline::default()
        .data(slice)
        .max(max_val)
        .style(Style::default().fg(color).bg(theme::BG_SURFACE));
    frame.render_widget(sparkline, chunks[1]);
}

fn render_protocol_mix(frame: &mut Frame, area: Rect, snapshot: &AppSnapshot) {
    let block = Block::default()
        .title(theme::solid_title_line(
            Line::from(vec![
                Span::styled(" # ", Style::default().fg(theme::INDIGO)),
                Span::styled(
                    "Protocol Mix ",
                    Style::default()
                        .fg(theme::TEXT_BRIGHT)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            theme::BG_TITLE_PRIMARY,
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(theme::BORDER_DIM))
        .style(Style::default().bg(theme::BG_SURFACE).fg(theme::TEXT_PRIMARY));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height < 3 || inner.width < 14 {
        return;
    }

    let ordered = [
        (Protocol::Tls, "TLS"),
        (Protocol::Tcp, "TCP"),
        (Protocol::Udp, "UDP"),
        (Protocol::Dns, "DNS"),
        (Protocol::Http, "HTTP"),
        (Protocol::Icmp, "ICMP"),
    ];

    let bars: Vec<Bar> = ordered
        .iter()
        .map(|(proto, label)| {
            let count = snapshot.protocol_counts.get(proto).copied().unwrap_or(0);
            let color = theme::protocol_color(*proto);
            Bar::default()
                .value(count)
                .text_value(theme::format_count(count))
                .label(Line::from(*label).style(Style::default().fg(color)))
                .style(Style::default().fg(color))
                .value_style(
                    Style::default()
                        .fg(theme::BG_APP)
                        .bg(color)
                        .add_modifier(Modifier::BOLD),
                )
        })
        .collect();

    let (bar_width, bar_gap) = if inner.width >= 36 {
        (4u16, 2u16)
    } else if inner.width >= 29 {
        (4u16, 1u16)
    } else if inner.width >= 23 {
        (3u16, 1u16)
    } else {
        (2u16, 1u16)
    };

    let chart = BarChart::default()
        .data(BarGroup::default().bars(&bars))
        .bar_width(bar_width)
        .bar_gap(bar_gap)
        .group_gap(0)
        .style(Style::default().bg(theme::BG_SURFACE))
        .label_style(Style::default().fg(theme::TEXT_SECONDARY));

    frame.render_widget(chart, inner);
}

fn render_trust_posture(frame: &mut Frame, area: Rect, snapshot: &AppSnapshot) {
    let vc = &snapshot.verdict_counts;
    let (border_color, title_bg, icon_fg) = if vc.threat > 0 {
        (theme::CRIMSON, theme::BG_TITLE_ALERT, theme::TEXT_BRIGHT)
    } else if vc.suspicious > 0 {
        (theme::ORANGE, theme::BG_TITLE_WARN, theme::TEXT_BRIGHT)
    } else {
        (theme::BORDER_DIM, theme::BG_TITLE_PRIMARY, theme::EMERALD)
    };
    let block = Block::default()
        .title(theme::solid_title_line(
            Line::from(vec![
                Span::styled(" + ", Style::default().fg(icon_fg)),
                Span::styled(
                    "Trust Posture ",
                    Style::default()
                        .fg(theme::TEXT_BRIGHT)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            title_bg,
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(theme::BG_SURFACE).fg(theme::TEXT_PRIMARY));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height < 6 || inner.width < 14 {
        return;
    }

    let total = vc.verified + vc.pending_ai + vc.unverified + vc.suspicious + vc.threat;
    let ratio = if total == 0 {
        1.0
    } else {
        (vc.verified as f64 / total as f64).clamp(0.0, 1.0)
    };
    let pct = (ratio * 100.0).round() as u16;

    let gauge_color = if vc.threat > 0 {
        theme::CRIMSON
    } else if vc.suspicious > 0 {
        theme::ORANGE
    } else if pct >= 70 {
        theme::EMERALD
    } else {
        theme::AMBER
    };

    let gauge_height = if inner.height >= 8 { 2 } else { 1 };
    let chunks = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([
            Constraint::Length(gauge_height),
            Constraint::Length(if inner.height >= 7 { 1 } else { 0 }),
            Constraint::Min(5),
        ])
        .split(inner);

    let gauge_label = if total == 0 {
        "100% Clean (0 tracked)".to_string()
    } else {
        format!("{}% Verified ({}/{})", pct, vc.verified, total)
    };

    let gauge = Gauge::default()
        .use_unicode(true)
        .ratio(ratio)
        .label(Span::styled(
            gauge_label,
            Style::default()
                .fg(theme::TEXT_BRIGHT)
                .add_modifier(Modifier::BOLD),
        ))
        .gauge_style(Style::default().fg(gauge_color).bg(theme::BG_SURFACE_ALT));
    frame.render_widget(gauge, chunks[0]);

    let bar_w = (inner.width as usize).saturating_sub(18).clamp(4, 16);
    let breakdown = [
        ("Verified  ", vc.verified, theme::EMERALD),
        ("Pending AI", vc.pending_ai, theme::AMBER),
        ("Unverified", vc.unverified, theme::AMBER),
        ("Suspicious", vc.suspicious, theme::ORANGE),
        ("Threat    ", vc.threat, theme::CRIMSON),
    ];

    let denom = total.max(1);
    let lines: Vec<Line> = breakdown
        .iter()
        .map(|(label, count, color)| {
            let filled = if *count == 0 {
                0
            } else {
                ((*count * bar_w) / denom).max(1).min(bar_w)
            };
            let empty = bar_w.saturating_sub(filled);
            Line::from(vec![
                Span::styled(format!(" {}", label), Style::default().fg(*color)),
                Span::raw(" "),
                Span::styled("█".repeat(filled), Style::default().fg(*color)),
                Span::styled("░".repeat(empty), Style::default().fg(theme::BORDER_DIM)),
                Span::styled(
                    format!(" {:>3}", count),
                    Style::default()
                        .fg(if *count > 0 {
                            theme::TEXT_BRIGHT
                        } else {
                            theme::TEXT_MUTED
                        })
                        .add_modifier(Modifier::BOLD),
                ),
            ])
        })
        .collect();

    frame.render_widget(Paragraph::new(lines), chunks[2]);
}

// ---------------------------------------------------------------------------
// Row 3: Operational Split — Priority Queue Preview & Activity/Errors Feed
// ---------------------------------------------------------------------------

fn render_operational_row(
    frame: &mut Frame,
    area: Rect,
    snapshot: &AppSnapshot,
    feed_scroll: usize,
    feed_filter: DashboardFeedFilter,
    frozen_feed: Option<&[DashboardFeedRow]>,
    new_feed_items: usize,
) -> u16 {
    let cols = Layout::default()
        .direction(LayoutDirection::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(area);

    render_priority_queue_preview(frame, cols[0], snapshot);
    render_activity_and_errors_feed(
        frame,
        cols[1],
        snapshot,
        feed_scroll,
        feed_filter,
        frozen_feed,
        new_feed_items,
    )
}

fn render_priority_queue_preview(frame: &mut Frame, area: Rect, snapshot: &AppSnapshot) {
    let mut urgent: Vec<&QueueItem> = snapshot
        .queue
        .iter()
        .filter(|q| q.verdict != TrustVerdict::VerifiedBenign)
        .collect();

    urgent.sort_by(|a, b| {
        b.verdict
            .severity_rank()
            .cmp(&a.verdict.severity_rank())
            .then_with(|| b.risk_score.cmp(&a.risk_score))
            .then_with(|| b.last_seen.cmp(&a.last_seen))
    });

    let open_count = urgent
        .iter()
        .filter(|q| q.verdict != TrustVerdict::Dismissed)
        .count();
    let dismissed_count = urgent
        .iter()
        .filter(|q| q.verdict == TrustVerdict::Dismissed)
        .count();
    let has_threat = urgent.iter().any(|q| q.verdict == TrustVerdict::Threat);
    let has_suspicious = urgent.iter().any(|q| q.verdict == TrustVerdict::Suspicious);
    let (border_color, title_bg, icon_fg) = if has_threat {
        (theme::CRIMSON, theme::BG_TITLE_ALERT, theme::TEXT_BRIGHT)
    } else if has_suspicious {
        (theme::ORANGE, theme::BG_TITLE_WARN, theme::TEXT_BRIGHT)
    } else if open_count > 0 {
        (theme::BORDER_FOCUS, theme::BG_TITLE_FOCUS, theme::AMBER)
    } else if dismissed_count > 0 {
        (theme::BORDER_DIM, theme::BG_TITLE_MUTED, theme::AMBER)
    } else {
        (theme::BORDER_DIM, theme::BG_TITLE_MUTED, theme::EMERALD)
    };

    let count_badge = if dismissed_count > 0 {
        format!("({} open, {} dism) ", open_count, dismissed_count)
    } else {
        format!("({}) ", open_count)
    };

    let title = Line::from(vec![
        Span::styled(" ! ", Style::default().fg(icon_fg)),
        Span::styled(
            "Priority Threat & Unverified Queue ",
            Style::default()
                .fg(theme::TEXT_BRIGHT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            count_badge,
            Style::default()
                .fg(theme::AMBER)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("[2] Open Queue ", Style::default().fg(theme::CYAN_BRIGHT)),
    ]);

    let block = Block::default()
        .title(theme::solid_title_line(title, title_bg))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(theme::BG_SURFACE).fg(theme::TEXT_PRIMARY));
    let inner = block.inner(area);

    if urgent.is_empty() {
        let empty = Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                "[OK] All observed network flows are verified.",
                Style::default()
                    .fg(theme::EMERALD)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                "Press [2] to view the full queue or [6] to monitor the live stream.",
                Style::default().fg(theme::TEXT_MUTED),
            )),
        ])
        .alignment(Alignment::Center)
        .block(block);
        frame.render_widget(empty, area);
        return;
    }

    let max_rows = inner.height.saturating_sub(1) as usize;
    let compact = inner.width < 60;

    let rows: Vec<Row> = urgent
        .into_iter()
        .take(max_rows.max(1))
        .enumerate()
        .map(|(idx, item)| {
            let ep_budget: usize = if compact { 18 } else { 28 };
            let port_suffix = format!(":{}", item.key.remote_port);
            let host_budget = ep_budget.saturating_sub(port_suffix.len()).max(6);
            let (ep_host, ep_host_style) = match &item.hostname {
                Some(h) if !h.is_empty() => (
                    theme::truncate(h, host_budget),
                    if item.verdict == TrustVerdict::Threat {
                        Style::default()
                            .fg(theme::TEXT_BRIGHT)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(theme::CYAN_BRIGHT)
                    },
                ),
                _ => (
                    theme::truncate(&item.key.remote_ip.to_string(), host_budget),
                    if item.verdict == TrustVerdict::Threat {
                        Style::default()
                            .fg(theme::TEXT_BRIGHT)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(theme::TEXT_PRIMARY)
                    },
                ),
            };
            let endpoint_line = Line::from(vec![
                Span::styled(ep_host, ep_host_style),
                Span::styled(port_suffix, Style::default().fg(theme::TEXT_SECONDARY)),
            ]);
            let proc_name = item
                .process
                .as_ref()
                .map(|p| p.name.as_str())
                .unwrap_or("unknown");
            let proc_style = if item.process.is_some() {
                if item.verdict == TrustVerdict::Threat {
                    Style::default()
                        .fg(theme::TEXT_BRIGHT)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(theme::EMERALD)
                }
            } else {
                Style::default().fg(theme::TEXT_MUTED)
            };

            let risk_cell = if compact {
                Cell::from(Span::styled(
                    format!("{:>3}", item.risk_score),
                    Style::default()
                        .fg(theme::risk_color(item.risk_score))
                        .add_modifier(Modifier::BOLD),
                ))
            } else {
                Cell::from(theme::risk_bar(item.risk_score, 5))
            };

            Row::new(vec![
                Cell::from(theme::verdict_badge_compact(item.verdict)),
                risk_cell,
                Cell::from(theme::direction_span(item.direction)),
                Cell::from(endpoint_line),
                Cell::from(theme::truncate(proc_name, 13)).style(proc_style),
            ])
            .style(theme::zebra_row_style(idx))
        })
        .collect();

    let widths = if compact {
        vec![
            Constraint::Length(10),
            Constraint::Length(4),
            Constraint::Length(6),
            Constraint::Min(14),
            Constraint::Length(11),
        ]
    } else {
        vec![
            Constraint::Length(10),
            Constraint::Length(9),
            Constraint::Length(6),
            Constraint::Min(18),
            Constraint::Length(13),
        ]
    };

    let table = Table::new(rows, widths)
        .header(theme::table_header(&[
            "Verdict", "Risk", "Dir", "Endpoint", "Process",
        ]))
        .block(block)
        .column_spacing(1);

    frame.render_widget(table, area);
}

fn render_activity_and_errors_feed(
    frame: &mut Frame,
    area: Rect,
    snapshot: &AppSnapshot,
    feed_scroll: usize,
    feed_filter: DashboardFeedFilter,
    frozen_feed: Option<&[DashboardFeedRow]>,
    new_feed_items: usize,
) -> u16 {
    let is_locked = feed_scroll > 0 || frozen_feed.is_some();

    let title = if is_locked {
        let badge_full = if new_feed_items > 0 {
            format!(" LOCKED (+{} new) [g/↑: Live] ", new_feed_items)
        } else {
            " LOCKED [g/↑: Live] ".to_string()
        };
        let badge_short = if new_feed_items > 0 {
            format!(" LOCKED (+{} new) ", new_feed_items)
        } else {
            " LOCKED ".to_string()
        };

        let budget = area.width.saturating_sub(2) as usize;
        let full_len = badge_full.chars().count();
        let (label, badge) = if 3 + 33 + full_len + 1 <= budget {
            ("Recent Errors & AI Activity Feed ", badge_full)
        } else if 3 + 21 + full_len + 1 <= budget {
            ("Errors & AI Activity ", badge_full)
        } else if 3 + 14 + full_len + 1 <= budget {
            ("Activity Feed ", badge_full)
        } else if 3 + 5 + full_len + 1 <= budget {
            ("Feed ", badge_full)
        } else {
            ("Feed ", badge_short)
        };

        Line::from(vec![
            Span::styled(" > ", Style::default().fg(theme::TEXT_BRIGHT)),
            Span::styled(
                label,
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                badge,
                Style::default()
                    .fg(theme::AMBER)
                    .bg(theme::AMBER_BG)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
        ])
    } else {
        Line::from(vec![
            Span::styled(" > ", Style::default().fg(theme::MAGENTA)),
            Span::styled(
                "Recent Errors & AI Activity Feed ",
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        ])
    };

    let title_bg = if is_locked {
        theme::BG_TITLE_WARN
    } else {
        theme::BG_TITLE_MUTED
    };

    let block = Block::default()
        .title(theme::solid_title_line(title, title_bg))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(if is_locked {
            theme::AMBER
        } else {
            theme::BORDER_DIM
        }))
        .style(Style::default().bg(theme::BG_SURFACE).fg(theme::TEXT_PRIMARY));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width < 12 {
        return 0;
    }

    let live_storage: Vec<DashboardFeedRow>;
    let all_feed: &[DashboardFeedRow] = if let Some(frozen) = frozen_feed {
        frozen
    } else {
        live_storage = build_dashboard_feed(snapshot);
        &live_storage
    };

    let mut ai_count = 0usize;
    let mut err_count = 0usize;
    let mut act_count = 0usize;
    for row in all_feed {
        match row.category {
            FeedCategory::Ai => ai_count += 1,
            FeedCategory::Error => err_count += 1,
            FeedCategory::Activity => act_count += 1,
        }
    }

    // Split inner area into a 1-line pinned Attribution Lane Legend / Filter Strip + scrollable list.
    let (legend_area, list_area) = if inner.height >= 3 {
        let parts = Layout::default()
            .direction(LayoutDirection::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        (Some(parts[0]), parts[1])
    } else {
        (None, inner)
    };

    if let Some(leg_rect) = legend_area {
        let all_active = feed_filter == DashboardFeedFilter::All;
        let ai_active = feed_filter == DashboardFeedFilter::AiOnly;
        let err_active = feed_filter == DashboardFeedFilter::ErrorsOnly;
        let act_active = feed_filter == DashboardFeedFilter::ActivityOnly;

        let legend = Line::from(vec![
            Span::styled(
                " [f] ",
                Style::default()
                    .fg(theme::CYAN_BRIGHT)
                    .bg(theme::BG_CHIP)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                if all_active { " ALL " } else { " all " },
                if all_active {
                    Style::default()
                        .fg(theme::BG_APP)
                        .bg(theme::CYAN)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(theme::TEXT_MUTED)
                },
            ),
            Span::styled(" │ ", Style::default().fg(theme::BORDER_DIM)),
            Span::styled(
                format!(" AI {} ", ai_count),
                if ai_active {
                    Style::default()
                        .fg(theme::BG_APP)
                        .bg(theme::MAGENTA)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                        .fg(theme::TEXT_BRIGHT)
                        .bg(theme::MAGENTA_BG)
                        .add_modifier(Modifier::BOLD)
                },
            ),
            Span::raw(" "),
            Span::styled(
                format!(" ERR {} ", err_count),
                if err_active {
                    Style::default()
                        .fg(theme::TEXT_BRIGHT)
                        .bg(theme::CRIMSON)
                        .add_modifier(Modifier::BOLD)
                } else if err_count > 0 {
                    Style::default()
                        .fg(theme::AMBER)
                        .bg(theme::AMBER_BG)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                        .fg(theme::TEXT_MUTED)
                        .bg(theme::BG_CHIP)
                },
            ),
            Span::raw(" "),
            Span::styled(
                format!(" ACT {} ", act_count),
                if act_active {
                    Style::default()
                        .fg(theme::BG_APP)
                        .bg(theme::CYAN_BRIGHT)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                        .fg(theme::TEXT_SECONDARY)
                        .bg(theme::BG_CHIP)
                        .add_modifier(Modifier::BOLD)
                },
            ),
        ]);
        frame.render_widget(
            Paragraph::new(legend).style(Style::default().bg(theme::BG_SURFACE_ALT)),
            leg_rect,
        );
    }

    let visible_feed = filter_dashboard_feed(all_feed, feed_filter);

    if visible_feed.is_empty() {
        let empty_msg = if all_feed.is_empty() {
            snapshot.capture_mode_reason.as_str()
        } else {
            "No entries in this lane. Press [f] to switch feed filter."
        };
        let empty = Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                empty_msg,
                Style::default().fg(theme::TEXT_SECONDARY),
            )),
            Line::from(Span::styled(
                "Waiting for telemetry events & AI verdicts...",
                Style::default().fg(theme::TEXT_MUTED),
            )),
        ])
        .alignment(Alignment::Center);
        frame.render_widget(empty, list_area);
        return list_area.height;
    }

    let max_lines = list_area.height as usize;
    let wide_feed = list_area.width >= 54;
    let sub_w = if wide_feed { 7 } else { 6 };
    let fixed_prefix = 5 + 1 + 8 + 1 + sub_w + 3; // lane(5) + sp + HH:MM:SS(8) + sp + sub + " │ "
    let msg_budget = (list_area.width as usize).saturating_sub(fixed_prefix).max(8);
    let clamped_scroll = feed_scroll.min(visible_feed.len().saturating_sub(1));

    let items: Vec<ListItem> = visible_feed
        .iter()
        .skip(clamped_scroll)
        .take(max_lines.max(1))
        .enumerate()
        .map(|(idx, row)| {
            let (lane_style, sub_color, rail_color) = match row.category {
                FeedCategory::Ai => {
                    let is_alert = row.severity >= Severity::High
                        || row.message.starts_with("THREAT")
                        || row.message.starts_with("SUSPICIOUS");
                    let pill = if is_alert {
                        Style::default()
                            .fg(theme::TEXT_BRIGHT)
                            .bg(theme::BG_TITLE_ALERT)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default()
                            .fg(theme::TEXT_BRIGHT)
                            .bg(theme::MAGENTA_BG)
                            .add_modifier(Modifier::BOLD)
                    };
                    (pill, theme::MAGENTA, theme::INDIGO)
                }
                FeedCategory::Error => {
                    let pill = match row.severity {
                        Severity::Critical | Severity::High => Style::default()
                            .fg(theme::TEXT_BRIGHT)
                            .bg(theme::BG_TITLE_ALERT)
                            .add_modifier(Modifier::BOLD),
                        Severity::Medium => Style::default()
                            .fg(theme::AMBER)
                            .bg(theme::AMBER_BG)
                            .add_modifier(Modifier::BOLD),
                        _ => Style::default()
                            .fg(theme::ORANGE)
                            .bg(theme::ORANGE_BG)
                            .add_modifier(Modifier::BOLD),
                    };
                    let sc = if row.severity >= Severity::High {
                        theme::CRIMSON
                    } else if row.severity == Severity::Medium {
                        theme::AMBER
                    } else {
                        theme::ORANGE
                    };
                    (pill, sc, sc)
                }
                FeedCategory::Activity => (
                    Style::default()
                        .fg(theme::CYAN_BRIGHT)
                        .bg(theme::BG_CHIP)
                        .add_modifier(Modifier::BOLD),
                    theme::TEXT_SECONDARY,
                    theme::BORDER_DIM,
                ),
            };

            let msg_style = match row.category {
                FeedCategory::Ai => {
                    if row.severity >= Severity::High || row.message.starts_with("THREAT") {
                        Style::default()
                            .fg(theme::TEXT_BRIGHT)
                            .add_modifier(Modifier::BOLD)
                    } else if row.message.starts_with("Auto-verified") {
                        Style::default().fg(theme::EMERALD)
                    } else {
                        Style::default().fg(theme::TEXT_PRIMARY)
                    }
                }
                FeedCategory::Error => match row.severity {
                    Severity::Critical | Severity::High => Style::default()
                        .fg(theme::TEXT_BRIGHT)
                        .add_modifier(Modifier::BOLD),
                    Severity::Medium => Style::default().fg(theme::TEXT_PRIMARY),
                    _ => Style::default().fg(theme::TEXT_SECONDARY),
                },
                FeedCategory::Activity => match row.severity {
                    Severity::Critical | Severity::High => Style::default()
                        .fg(theme::TEXT_BRIGHT)
                        .add_modifier(Modifier::BOLD),
                    Severity::Medium => Style::default().fg(theme::TEXT_PRIMARY),
                    _ => Style::default().fg(theme::TEXT_MUTED),
                },
            };

            let sub_label = format!("{:<width$}", theme::truncate(&row.source, sub_w), width = sub_w);

            let line = Line::from(vec![
                Span::styled(row.category.lane_tag(), lane_style),
                Span::raw(" "),
                Span::styled(
                    format!("{} ", theme::format_hms(row.timestamp)),
                    Style::default().fg(theme::TEXT_MUTED),
                ),
                Span::styled(sub_label, Style::default().fg(sub_color).add_modifier(Modifier::BOLD)),
                Span::styled(" │ ", Style::default().fg(rail_color)),
                Span::styled(theme::truncate(&row.message, msg_budget), msg_style),
            ]);
            ListItem::new(line).style(theme::zebra_row_style(clamped_scroll + idx))
        })
        .collect();

    let list = List::new(items);
    frame.render_widget(list, list_area);

    if (visible_feed.len() > max_lines || is_locked) && visible_feed.len() > 1 && list_area.height >= 2 {
        let mut sb_state = ScrollbarState::new(visible_feed.len()).position(clamped_scroll);
        let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .begin_symbol(Some("▲"))
            .end_symbol(Some("▼"))
            .track_symbol(Some("│"))
            .thumb_symbol("█")
            .style(Style::default().fg(theme::BORDER_DIM))
            .thumb_style(Style::default().fg(if is_locked {
                theme::AMBER
            } else {
                theme::CYAN
            }));
        frame.render_stateful_widget(scrollbar, list_area, &mut sb_state);
    }

    list_area.height
}
