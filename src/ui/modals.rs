use ratatui::layout::{Alignment, Constraint, Direction as LayoutDirection, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph, Wrap};
use ratatui::Frame;

use crate::types::{EndpointRecord, NetworkError, QueueItem, TrafficEvent, TrustVerdict};
use crate::ui::theme;

/// Item shown in the Full Detail Inspector modal.
pub enum DetailTarget<'a> {
    Queue(&'a QueueItem),
    Endpoint {
        kind: &'static str,
        record: &'a EndpointRecord,
    },
    Error(&'a NetworkError),
    Stream(&'a TrafficEvent),
}

/// Compute a centered popup rectangle sized by percentage with safe clamping.
pub fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vert = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([
            Constraint::Percentage((100u16.saturating_sub(percent_y)) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100u16.saturating_sub(percent_y)) / 2),
        ])
        .split(area);

    Layout::default()
        .direction(LayoutDirection::Horizontal)
        .constraints([
            Constraint::Percentage((100u16.saturating_sub(percent_x)) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100u16.saturating_sub(percent_x)) / 2),
        ])
        .split(vert[1])[1]
}

// ---------------------------------------------------------------------------
// 1. Full Detail Inspector Popup (`Enter`)
// ---------------------------------------------------------------------------

pub fn render_detail_modal(
    frame: &mut Frame,
    area: Rect,
    target: &DetailTarget<'_>,
    scroll: u16,
) {
    let popup = centered_rect(76, 80, area);
    if popup.width < 30 || popup.height < 10 {
        return;
    }

    frame.render_widget(Clear, popup);

    let wide_footer = popup.width >= 96;
    let (title_text, border_color, body_lines, footer_line) = match target {
        DetailTarget::Queue(item) => {
            let v_lbl = if item.user_verified || item.verdict == TrustVerdict::VerifiedBenign {
                " Unverify  "
            } else {
                " Verify  "
            };
            let f_lbl = if item.user_flagged { " Unflag  " } else { " Flag  " };
            let d_lbl = if item.verdict == TrustVerdict::Dismissed {
                " Restore  "
            } else {
                " Dismiss  "
            };
            let v_short = if item.user_verified || item.verdict == TrustVerdict::VerifiedBenign {
                " Unv "
            } else {
                " Ver "
            };
            let f_short = if item.user_flagged { " Unf " } else { " Flg " };
            let d_short = if item.verdict == TrustVerdict::Dismissed {
                " Rest "
            } else {
                " Dism "
            };
            (
                format!(" Queue Item #{} — Full Telemetry & AI Triage ", item.id),
                theme::verdict_color(item.verdict),
                build_queue_detail_lines(item),
                if wide_footer {
                    Line::from(vec![
                        Span::styled("[v]", Style::default().fg(theme::EMERALD).add_modifier(Modifier::BOLD)),
                        Span::styled(v_lbl, Style::default().fg(theme::TEXT_SECONDARY)),
                        Span::styled("[f]", Style::default().fg(theme::CRIMSON).add_modifier(Modifier::BOLD)),
                        Span::styled(f_lbl, Style::default().fg(theme::TEXT_SECONDARY)),
                        Span::styled("[d]", Style::default().fg(theme::AMBER).add_modifier(Modifier::BOLD)),
                        Span::styled(d_lbl, Style::default().fg(theme::TEXT_SECONDARY)),
                        Span::styled("[u]", Style::default().fg(theme::CYAN_BRIGHT).add_modifier(Modifier::BOLD)),
                        Span::styled(" Revert  ", Style::default().fg(theme::TEXT_SECONDARY)),
                        Span::styled("[a]", Style::default().fg(theme::INDIGO).add_modifier(Modifier::BOLD)),
                        Span::styled(" AI  ", Style::default().fg(theme::TEXT_SECONDARY)),
                        Span::styled("[m]", Style::default().fg(theme::MAGENTA).add_modifier(Modifier::BOLD)),
                        Span::styled(" Ask AI  ", Style::default().fg(theme::TEXT_SECONDARY)),
                        Span::styled("[x]", Style::default().fg(theme::CYAN_BRIGHT).add_modifier(Modifier::BOLD)),
                        Span::styled(" Export Item  ", Style::default().fg(theme::TEXT_SECONDARY)),
                        Span::styled("[Esc]", Style::default().fg(theme::AMBER).add_modifier(Modifier::BOLD)),
                        Span::styled(" Close", Style::default().fg(theme::TEXT_SECONDARY)),
                    ])
                } else {
                    Line::from(vec![
                        Span::styled("[v]", Style::default().fg(theme::EMERALD).add_modifier(Modifier::BOLD)),
                        Span::styled(v_short, Style::default().fg(theme::TEXT_SECONDARY)),
                        Span::styled("[f]", Style::default().fg(theme::CRIMSON).add_modifier(Modifier::BOLD)),
                        Span::styled(f_short, Style::default().fg(theme::TEXT_SECONDARY)),
                        Span::styled("[d]", Style::default().fg(theme::AMBER).add_modifier(Modifier::BOLD)),
                        Span::styled(d_short, Style::default().fg(theme::TEXT_SECONDARY)),
                        Span::styled("[u]", Style::default().fg(theme::CYAN_BRIGHT).add_modifier(Modifier::BOLD)),
                        Span::styled("Rev ", Style::default().fg(theme::TEXT_SECONDARY)),
                        Span::styled("[a]", Style::default().fg(theme::INDIGO).add_modifier(Modifier::BOLD)),
                        Span::styled("AI ", Style::default().fg(theme::TEXT_SECONDARY)),
                        Span::styled("[m]", Style::default().fg(theme::MAGENTA).add_modifier(Modifier::BOLD)),
                        Span::styled("Ask ", Style::default().fg(theme::TEXT_SECONDARY)),
                        Span::styled("[x]", Style::default().fg(theme::CYAN_BRIGHT).add_modifier(Modifier::BOLD)),
                        Span::styled(" Export Item ", Style::default().fg(theme::TEXT_SECONDARY)),
                        Span::styled("[Esc]", Style::default().fg(theme::AMBER).add_modifier(Modifier::BOLD)),
                        Span::styled(" Close", Style::default().fg(theme::TEXT_SECONDARY)),
                    ])
                },
            )
        }
        DetailTarget::Endpoint { kind, record } => (
            format!(" {} — {} ", kind, record.ip),
            theme::verdict_color(record.verdict),
            build_endpoint_detail_lines(record),
            Line::from(vec![
                Span::styled("[v]", Style::default().fg(theme::EMERALD).add_modifier(Modifier::BOLD)),
                Span::styled(
                    if record.user_verified { " Unverify  " } else { " Verify  " },
                    Style::default().fg(theme::TEXT_SECONDARY),
                ),
                Span::styled("[f]", Style::default().fg(theme::CRIMSON).add_modifier(Modifier::BOLD)),
                Span::styled(
                    if record.verdict == TrustVerdict::Threat { " Unflag  " } else { " Flag  " },
                    Style::default().fg(theme::TEXT_SECONDARY),
                ),
                Span::styled("[u]", Style::default().fg(theme::CYAN_BRIGHT).add_modifier(Modifier::BOLD)),
                Span::styled(" Revert  ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled("[m]", Style::default().fg(theme::MAGENTA).add_modifier(Modifier::BOLD)),
                Span::styled(" Ask AI  ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled("[x]", Style::default().fg(theme::CYAN_BRIGHT).add_modifier(Modifier::BOLD)),
                Span::styled(" Export Item  ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled("[Esc]", Style::default().fg(theme::AMBER).add_modifier(Modifier::BOLD)),
                Span::styled(" Close", Style::default().fg(theme::TEXT_SECONDARY)),
            ]),
        ),
        DetailTarget::Error(err) => (
            format!(" Network Error #{} — {} ", err.id, err.kind),
            theme::CRIMSON,
            build_error_detail_lines(err),
            Line::from(vec![
                Span::styled("[m]", Style::default().fg(theme::MAGENTA).add_modifier(Modifier::BOLD)),
                Span::styled(" Ask AI  ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled("[x]", Style::default().fg(theme::CYAN_BRIGHT).add_modifier(Modifier::BOLD)),
                Span::styled(" Export Item  ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled("[e]", Style::default().fg(theme::CYAN).add_modifier(Modifier::BOLD)),
                Span::styled(" List  ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled("[j/k]", Style::default().fg(theme::CYAN).add_modifier(Modifier::BOLD)),
                Span::styled(" Scroll  ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled("[Esc]", Style::default().fg(theme::AMBER).add_modifier(Modifier::BOLD)),
                Span::styled(" Close", Style::default().fg(theme::TEXT_SECONDARY)),
            ]),
        ),
        DetailTarget::Stream(ev) => (
            format!(" Live Stream Event #{} — {} ", ev.id, ev.protocol),
            theme::BORDER_FOCUS,
            build_stream_detail_lines(ev),
            Line::from(vec![
                Span::styled("[p]", Style::default().fg(theme::INDIGO).add_modifier(Modifier::BOLD)),
                Span::styled(" Promote  ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled("[m]", Style::default().fg(theme::MAGENTA).add_modifier(Modifier::BOLD)),
                Span::styled(" Ask AI  ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled("[x]", Style::default().fg(theme::CYAN_BRIGHT).add_modifier(Modifier::BOLD)),
                Span::styled(" Export Item  ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled("[j/k]", Style::default().fg(theme::CYAN).add_modifier(Modifier::BOLD)),
                Span::styled(" Scroll  ", Style::default().fg(theme::TEXT_SECONDARY)),
                Span::styled("[Esc]", Style::default().fg(theme::AMBER).add_modifier(Modifier::BOLD)),
                Span::styled(" Close", Style::default().fg(theme::TEXT_SECONDARY)),
            ]),
        ),
    };

    let icon_fg = if border_color == theme::CRIMSON || border_color == theme::ORANGE {
        theme::TEXT_BRIGHT
    } else {
        border_color
    };

    let block = theme::modal_block(
        Line::from(vec![
            Span::styled(" >", Style::default().fg(icon_fg)),
            Span::styled(
                title_text,
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        border_color,
    );
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let sections = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([Constraint::Min(4), Constraint::Length(1)])
        .split(inner);

    let body = Paragraph::new(body_lines)
        .wrap(Wrap { trim: false })
        .scroll((scroll, 0));
    frame.render_widget(body, sections[0]);

    let footer = Paragraph::new(footer_line)
        .alignment(Alignment::Center)
        .style(Style::default().bg(theme::BG_SURFACE_ALT));
    frame.render_widget(footer, sections[1]);
}

fn kv_line(key: &str, value: impl Into<String>, value_color: Color) -> Line<'static> {
    Line::from(vec![
        Span::styled(
            format!("{:<16}", key),
            Style::default().fg(theme::TEXT_SECONDARY),
        ),
        Span::styled(value.into(), Style::default().fg(value_color)),
    ])
}

fn build_queue_detail_lines(item: &QueueItem) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let mut hdr = vec![theme::verdict_badge(item.verdict), Span::raw("   ")];
    hdr.extend(theme::risk_bar_spans(item.risk_score, 12));
    hdr.push(Span::styled(
        format!("/100   (Heuristic Score: {})", item.heuristic_score),
        Style::default().fg(theme::TEXT_SECONDARY),
    ));
    lines.push(Line::from(hdr));
    lines.push(Line::from(""));

    lines.push(Line::from(vec![
        Span::styled(format!("{:<16}", "Direction:"), Style::default().fg(theme::TEXT_MUTED)),
        theme::direction_span(item.direction),
        Span::raw("    "),
        Span::styled("Protocol: ", Style::default().fg(theme::TEXT_MUTED)),
        theme::protocol_span(item.protocol),
        Span::raw("    "),
        Span::styled("Scope: ", Style::default().fg(theme::TEXT_MUTED)),
        theme::scope_span(item.remote_scope),
    ]));
    lines.push(kv_line(
        "Origin:",
        format!("{}:{}", item.origin_ip, item.origin_port),
        theme::TEXT_PRIMARY,
    ));
    lines.push(kv_line(
        "Destination:",
        format!("{}:{}", item.destination_ip, item.destination_port),
        theme::CYAN_BRIGHT,
    ));
    lines.push(kv_line(
        "Hostname / SNI:",
        item.hostname.clone().unwrap_or_else(|| "(unresolved)".to_string()),
        theme::CYAN_BRIGHT,
    ));

    if let Some(p) = &item.process {
        lines.push(kv_line(
            "Process:",
            format!("{} (PID {})", p.name, p.pid),
            theme::EMERALD,
        ));
        lines.push(kv_line(
            "Executable:",
            p.exe_path.clone().unwrap_or_else(|| "(unavailable)".to_string()),
            theme::TEXT_SECONDARY,
        ));
    } else {
        lines.push(kv_line("Process:", "(unattributed)", theme::AMBER));
    }

    lines.push(kv_line(
        "Traffic:",
        format!(
            "{} packets • {} • {} related errors",
            item.packets,
            theme::format_bytes(item.bytes),
            item.related_errors
        ),
        theme::TEXT_PRIMARY,
    ));
    lines.push(kv_line(
        "Observed:",
        format!(
            "First {}  |  Last {} ({})",
            theme::format_hms(item.first_seen),
            theme::format_hms(item.last_seen),
            theme::format_age(item.last_seen)
        ),
        theme::TEXT_SECONDARY,
    ));

    if let Some(note) = &item.user_note {
        lines.push(kv_line("User Note:", note.clone(), theme::AMBER));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "━━ Heuristic Signals ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
        Style::default()
            .fg(theme::AMBER)
            .add_modifier(Modifier::BOLD),
    )));
    if item.heuristic_reasons.is_empty() {
        lines.push(Line::from(Span::styled(
            "  • No elevated heuristic flags triggered.",
            Style::default().fg(theme::TEXT_MUTED),
        )));
    } else {
        for r in &item.heuristic_reasons {
            lines.push(Line::from(vec![
                Span::styled("  • ", Style::default().fg(theme::ORANGE)),
                Span::styled(r.clone(), Style::default().fg(theme::TEXT_PRIMARY)),
            ]));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "━━ Autonomous AI Assessment ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
        Style::default()
            .fg(theme::INDIGO)
            .add_modifier(Modifier::BOLD),
    )));
    if let Some(ai) = &item.ai_assessment {
        let tv: TrustVerdict = ai.verdict.into();
        let mut vline = vec![
            Span::styled(format!("{:<16}", "AI Verdict:"), Style::default().fg(theme::TEXT_MUTED)),
            theme::verdict_badge(tv),
            Span::raw("   "),
        ];
        vline.extend(theme::risk_bar_spans(ai.risk_score, 10));
        lines.push(Line::from(vline));
        lines.push(kv_line("Category:", ai.category.clone(), theme::CYAN_BRIGHT));
        lines.push(kv_line("Summary:", ai.summary.clone(), theme::TEXT_PRIMARY));
        lines.push(kv_line(
            "Action:",
            ai.recommended_action.clone(),
            theme::AMBER,
        ));
        lines.push(kv_line(
            "Engine:",
            format!(
                "{} • latency {}ms • assessed at {}",
                ai.model_name,
                ai.latency_ms,
                theme::format_hms(ai.assessed_at)
            ),
            theme::TEXT_MUTED,
        ));
    } else {
        lines.push(Line::from(Span::styled(
            "  Pending or not yet assessed by local LLM. Press [a] to force assessment.",
            Style::default().fg(theme::AMBER),
        )));
    }

    lines
}

fn build_endpoint_detail_lines(ep: &EndpointRecord) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let mut hdr = vec![theme::verdict_badge(ep.verdict), Span::raw("   ")];
    hdr.extend(theme::risk_bar_spans(ep.risk_score, 12));
    if ep.user_verified {
        hdr.push(Span::styled(
            "   [OK] USER VERIFIED",
            Style::default()
                .fg(theme::EMERALD)
                .add_modifier(Modifier::BOLD),
        ));
    }
    lines.push(Line::from(hdr));
    lines.push(Line::from(""));

    lines.push(kv_line("IP Address:", ep.ip.to_string(), theme::TEXT_PRIMARY));
    lines.push(kv_line("Network Scope:", ep.scope.to_string(), theme::CYAN_BRIGHT));
    lines.push(kv_line(
        "Hostnames/SNI:",
        if ep.hostnames.is_empty() {
            "(unresolved)".to_string()
        } else {
            ep.hostnames.iter().cloned().collect::<Vec<_>>().join(", ")
        },
        theme::CYAN_BRIGHT,
    ));
    lines.push(kv_line(
        "Protocols:",
        ep.protocols
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", "),
        theme::INDIGO,
    ));
    lines.push(kv_line(
        "Ports Seen:",
        ep.ports_seen
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", "),
        theme::TEXT_SECONDARY,
    ));
    lines.push(kv_line(
        "Processes:",
        if ep.processes.is_empty() {
            "(none)".to_string()
        } else {
            ep.processes.iter().cloned().collect::<Vec<_>>().join(", ")
        },
        theme::EMERALD,
    ));

    if !ep.process_paths.is_empty() {
        lines.push(Line::from(Span::styled(
            "Executable Paths:",
            Style::default().fg(theme::TEXT_MUTED),
        )));
        for path in &ep.process_paths {
            lines.push(Line::from(vec![
                Span::styled("  • ", Style::default().fg(theme::CYAN)),
                Span::styled(path.clone(), Style::default().fg(theme::TEXT_SECONDARY)),
            ]));
        }
    }

    lines.push(Line::from(""));
    lines.push(kv_line(
        "Inbound (RX):",
        format!("{} ({} packets)", theme::format_bytes(ep.bytes_in), ep.packets_in),
        theme::CYAN,
    ));
    lines.push(kv_line(
        "Outbound (TX):",
        format!("{} ({} packets)", theme::format_bytes(ep.bytes_out), ep.packets_out),
        theme::EMERALD,
    ));
    lines.push(kv_line(
        "Flows / Errors:",
        format!("{} flows • {} errors", ep.flow_count, ep.error_count),
        if ep.error_count > 0 {
            theme::CRIMSON
        } else {
            theme::TEXT_PRIMARY
        },
    ));
    lines.push(kv_line(
        "Observed:",
        format!(
            "First {}  |  Last {}",
            theme::format_hms(ep.first_seen),
            theme::format_hms(ep.last_seen)
        ),
        theme::TEXT_SECONDARY,
    ));

    if ep.ai_category.is_some() || ep.ai_summary.is_some() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "━━ Autonomous AI Intelligence ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
            Style::default()
                .fg(theme::INDIGO)
                .add_modifier(Modifier::BOLD),
        )));
        if let Some(c) = &ep.ai_category {
            lines.push(kv_line("Category:", c.clone(), theme::CYAN_BRIGHT));
        }
        if let Some(s) = &ep.ai_summary {
            lines.push(kv_line("Summary:", s.clone(), theme::TEXT_PRIMARY));
        }
    }

    lines
}

fn build_error_detail_lines(err: &NetworkError) -> Vec<Line<'static>> {
    let mut lines = vec![
        Line::from(vec![
            theme::severity_badge(err.severity),
            Span::raw("  "),
            Span::styled(
                err.kind.to_string(),
                theme::severity_style(err.severity),
            ),
            Span::styled(
                format!("   @ {}", theme::format_hms(err.timestamp)),
                Style::default().fg(theme::TEXT_MUTED),
            ),
        ]),
        Line::from(""),
        kv_line(
            "Origin:",
            match (err.src_ip, err.src_port) {
                (Some(ip), Some(p)) => format!("{}:{}", ip, p),
                (Some(ip), None) => ip.to_string(),
                _ => "(local / interface)".to_string(),
            },
            theme::TEXT_PRIMARY,
        ),
        kv_line(
            "Destination:",
            match (err.dst_ip, err.dst_port) {
                (Some(ip), Some(p)) => format!("{}:{}", ip, p),
                (Some(ip), None) => ip.to_string(),
                _ => "(none)".to_string(),
            },
            theme::CYAN_BRIGHT,
        ),
        kv_line(
            "Domain:",
            err.domain.clone().unwrap_or_else(|| "(none)".to_string()),
            theme::CYAN_BRIGHT,
        ),
    ];

    if let Some(p) = &err.process {
        lines.push(kv_line(
            "Process:",
            format!("{} (PID {})", p.name, p.pid),
            theme::EMERALD,
        ));
        if let Some(path) = &p.exe_path {
            lines.push(kv_line("Executable:", path.clone(), theme::TEXT_SECONDARY));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "━━ Error Detail ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
        Style::default()
            .fg(theme::CRIMSON)
            .add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(Span::styled(
        err.detail.clone(),
        Style::default().fg(theme::TEXT_PRIMARY),
    )));
    lines
}

fn build_stream_detail_lines(ev: &TrafficEvent) -> Vec<Line<'static>> {
    let mut lines = vec![
        Line::from(vec![
            theme::direction_span(ev.direction),
            Span::raw("   "),
            theme::protocol_span(ev.protocol),
            Span::styled(
                format!("   Event #{}   @ {}", ev.id, theme::format_hms(ev.timestamp)),
                Style::default().fg(theme::TEXT_MUTED),
            ),
        ]),
        Line::from(""),
        kv_line(
            "Source:",
            format!("{}:{}", ev.src_ip, ev.src_port),
            theme::TEXT_PRIMARY,
        ),
        kv_line(
            "Destination:",
            format!("{}:{}", ev.dst_ip, ev.dst_port),
            theme::CYAN_BRIGHT,
        ),
        kv_line(
            "Volume:",
            format!("{} ({} packets)", theme::format_bytes(ev.bytes), ev.packets),
            theme::TEXT_PRIMARY,
        ),
        kv_line(
            "TCP Flags:",
            ev.tcp_flags.clone().unwrap_or_else(|| "—".to_string()),
            theme::AMBER,
        ),
        kv_line(
            "TCP State:",
            ev.tcp_state.clone().unwrap_or_else(|| "—".to_string()),
            theme::EMERALD,
        ),
        kv_line(
            "Hostname / SNI:",
            ev.hostname.clone().unwrap_or_else(|| "(unresolved)".to_string()),
            theme::CYAN_BRIGHT,
        ),
        kv_line(
            "Interface:",
            ev.interface_name.clone().unwrap_or_else(|| "—".to_string()),
            theme::TEXT_SECONDARY,
        ),
    ];

    if let Some(p) = &ev.process {
        lines.push(kv_line(
            "Process:",
            format!("{} (PID {})", p.name, p.pid),
            theme::EMERALD,
        ));
        if let Some(path) = &p.exe_path {
            lines.push(kv_line("Executable:", path.clone(), theme::TEXT_SECONDARY));
        }
    }

    if let Some(note) = &ev.note {
        lines.push(Line::from(""));
        lines.push(kv_line("Note:", note.clone(), theme::AMBER));
    }

    lines
}

// ---------------------------------------------------------------------------
// 2. Help Cheatsheet Popup (`?`)
// ---------------------------------------------------------------------------

pub fn render_help_modal(frame: &mut Frame, area: Rect) {
    let popup = centered_rect(88, 90, area);
    if popup.width < 36 || popup.height < 14 {
        return;
    }

    frame.render_widget(Clear, popup);

    let block = theme::modal_block(
        Line::from(vec![
            Span::styled(" ? ", Style::default().fg(theme::CYAN_BRIGHT).add_modifier(Modifier::BOLD)),
            Span::styled(
                "NetWatch — Keyboard & Mouse Cheatsheet ",
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        theme::BORDER_FOCUS,
    );
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let note_height = if inner.width >= 120 { 1 } else { 2 };
    let sections = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([
            Constraint::Min(8),
            Constraint::Length(note_height),
            Constraint::Length(1),
        ])
        .split(inner);

    let cols = Layout::default()
        .direction(LayoutDirection::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(sections[0]);

    let bind = |k: &'static str, desc: &'static str| -> Line<'static> {
        Line::from(vec![
            Span::styled(
                format!(" {:<10}", k),
                Style::default()
                    .fg(theme::CYAN_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(desc, Style::default().fg(theme::TEXT_PRIMARY)),
        ])
    };

    let tabs_desc = if cols[0].width >= 47 {
        "Jump to tab ([7] Chat, [8] Settings)"
    } else {
        "Tabs ([7] Chat, [8] Settings)"
    };

    let left_lines = vec![
        Line::from(Span::styled(
            " Navigation",
            Style::default()
                .fg(theme::CYAN)
                .add_modifier(Modifier::BOLD),
        )),
        bind("1 - 8", tabs_desc),
        bind("Tab/S-Tab", "Next / previous tab"),
        bind("j/k / ↑↓", "Select row / scroll chat"),
        bind("S / J,K", "Speed switch / Shift+↑↓ fast"),
        bind("PgUp/PgDn", "Move highlight 1 full page"),
        bind("g / G", "Jump to top / bottom"),
        bind("Enter/Esc", "Detail modal / close"),
        bind("Mouse", "Click tabs/rows; S-wheel fast"),
        Line::from(""),
        Line::from(Span::styled(
            " Filtering, Context & Stream",
            Style::default()
                .fg(theme::AMBER)
                .add_modifier(Modifier::BOLD),
        )),
        bind("/", "Incremental search filter"),
        bind("t / s", "Cycle filter / sort order"),
        bind("m", "Ask AI about item (2-6)"),
        bind("Space / p", "Pause / Promote stream"),
        Line::from(""),
        Line::from(Span::styled(
            " Export & Full-Screen",
            Style::default()
                .fg(theme::EMERALD)
                .add_modifier(Modifier::BOLD),
        )),
        bind("e", "Export active sorted list"),
        bind("E", "Export all sorted threat lists"),
        bind("x", "Export selected individual item"),
        bind("F11", "Toggle full-screen mode"),
    ];

    let right_lines = vec![
        Line::from(Span::styled(
            " AI Analyst Chat ([7] AI Chat)",
            Style::default()
                .fg(theme::INDIGO)
                .add_modifier(Modifier::BOLD),
        )),
        bind("Enter", "Send prompt / focus input"),
        bind("i / Esc", "INSERT typing / NAV mode"),
        bind("F1 - F4", "Quick telemetry prompts"),
        bind("↑↓/PgUpDn", "Scroll chat while typing"),
        bind("Ctrl+L", "Clear AI chat conversation"),
        bind("Ctrl+X", "Detach focused context"),
        Line::from(""),
        Line::from(Span::styled(
            " Reversible Triage (Tabs 2-4)",
            Style::default()
                .fg(theme::CRIMSON)
                .add_modifier(Modifier::BOLD),
        )),
        bind("v", "Toggle VERIFIED / allowlist"),
        bind("f", "Toggle THREAT flag"),
        bind("d", "Toggle DISMISSED / restore"),
        bind("u", "Undo / revert user marking"),
        bind("a / c", "Reassess AI / clear dismissed"),
        bind("!", "Inspect active Threat Alert"),
        Line::from(""),
        Line::from(Span::styled(
            " System & Local MCP Server",
            Style::default()
                .fg(theme::TEXT_MUTED)
                .add_modifier(Modifier::BOLD),
        )),
        bind("F10", "Open [8] Settings & MCP Config"),
        bind("? / q", "Toggle help / Quit"),
        bind("Ctrl+C", "Quit cleanly from any mode"),
    ];

    frame.render_widget(Paragraph::new(left_lines).wrap(Wrap { trim: false }), cols[0]);
    frame.render_widget(Paragraph::new(right_lines).wrap(Wrap { trim: false }), cols[1]);

    let scroll_note = Paragraph::new(Line::from(vec![
        Span::styled(
            " Scroll Lock ",
            Style::default()
                .fg(theme::AMBER)
                .bg(theme::AMBER_BG)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            "Scrolling away from top/live locks log pushdown; return to top [g/↑] or bottom [G in Chat] to resume live",
            Style::default().fg(theme::TEXT_SECONDARY),
        ),
    ]))
    .alignment(Alignment::Center)
    .wrap(Wrap { trim: true });
    frame.render_widget(scroll_note, sections[1]);

    let footer = Paragraph::new(Line::from(vec![
        Span::styled("Press ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled("[Esc]", Style::default().fg(theme::AMBER).add_modifier(Modifier::BOLD)),
        Span::styled(" or ", Style::default().fg(theme::TEXT_MUTED)),
        Span::styled("[?]", Style::default().fg(theme::CYAN_BRIGHT).add_modifier(Modifier::BOLD)),
        Span::styled(" to close", Style::default().fg(theme::TEXT_MUTED)),
    ]))
    .alignment(Alignment::Center)
    .style(Style::default().bg(theme::BG_SURFACE_ALT));
    frame.render_widget(footer, sections[2]);
}

// ---------------------------------------------------------------------------
// 3. Search Input Overlay (`/`)
// ---------------------------------------------------------------------------

pub fn render_search_overlay(frame: &mut Frame, area: Rect, query: &str) {
    if area.width < 30 || area.height < 6 {
        return;
    }

    let width = area.width.saturating_sub(8).clamp(32, 74);
    let x = area.x + (area.width.saturating_sub(width)) / 2;
    let y = area.y + area.height.saturating_sub(5);
    let rect = Rect {
        x,
        y,
        width,
        height: 3,
    };

    frame.render_widget(Clear, rect);

    let block = theme::modal_block(
        Line::from(vec![
            Span::styled(" / ", Style::default().fg(theme::TEXT_BRIGHT).add_modifier(Modifier::BOLD)),
            Span::styled(
                "Live Filter ",
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "[Enter] Apply  [Esc] Clear ",
                Style::default().fg(theme::CYAN_BRIGHT),
            ),
        ]),
        theme::CYAN,
    );

    let line = Line::from(vec![
        Span::styled("/ ", Style::default().fg(theme::CYAN_BRIGHT).add_modifier(Modifier::BOLD)),
        Span::styled(query.to_string(), Style::default().fg(theme::TEXT_PRIMARY)),
        Span::styled("█", Style::default().fg(theme::CYAN_BRIGHT)),
    ]);

    frame.render_widget(Paragraph::new(line).block(block), rect);
}

// ---------------------------------------------------------------------------
// 4. Floating Toast Notification Banner
// ---------------------------------------------------------------------------

pub fn render_toast_banner(frame: &mut Frame, area: Rect, msg: &str) {
    if area.width < 24 || area.height < 6 {
        return;
    }

    let max_w = area.width.saturating_sub(4).min(64);
    let text = theme::truncate(msg, max_w.saturating_sub(7) as usize);
    let width = ((text.chars().count() + 7) as u16).min(max_w).max(18);
    let x = area.x + area.width.saturating_sub(width + 1);
    let y = area.y + area.height.saturating_sub(4);

    let rect = Rect {
        x,
        y,
        width,
        height: 3,
    };

    frame.render_widget(Clear, rect);

    let block = theme::modal_block(
        Line::from(Span::styled(
            " Notice ",
            Style::default()
                .fg(theme::TEXT_BRIGHT)
                .add_modifier(Modifier::BOLD),
        )),
        theme::EMERALD,
    );

    let content = Line::from(vec![
        Span::styled("* ", Style::default().fg(theme::EMERALD).add_modifier(Modifier::BOLD)),
        Span::styled(text, Style::default().fg(theme::TEXT_PRIMARY)),
    ]);

    frame.render_widget(Paragraph::new(content).block(block), rect);
}
