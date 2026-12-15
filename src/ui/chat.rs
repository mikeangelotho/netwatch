use ratatui::layout::{Alignment, Constraint, Direction as LayoutDirection, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Padding, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState,
};
use ratatui::Frame;

use crate::config::default_model_download_dir;
use crate::types::{
    AiEngineState, AppSnapshot, ChatMessage, ChatRole, ErrorKind, QueueItem, TrustVerdict,
};
use crate::ui::theme;

/// Predefined quick analyst prompts triggered by F1–F4 or mouse click.
pub const QUICK_PROMPTS: [(&str, &str); 4] = [
    (
        "F1",
        "Summarize top threats and unverified connections right now",
    ),
    (
        "F2",
        "Inspect all errors in the errors queue and explain their causes",
    ),
    (
        "F3",
        "Which local processes are generating the most external traffic?",
    ),
    (
        "F4",
        "Check inbound/unusual ports and look up suspicious public IPs",
    ),
];

/// Live tool capabilities surfaced in the right sidebar when height permits.
const AI_TOOL_CAPABILITIES: [&str; 7] = [
    "Errors",
    "Queue",
    "Endpoints",
    "Stream",
    "Activity",
    "IP Intel",
    "Web Search",
];

/// Interactive geometry & scroll metrics recorded each frame by `render_chat_view`.
#[derive(Debug, Clone, Default)]
pub struct ChatLayoutAreas {
    pub transcript_area: Rect,
    pub input_area: Rect,
    pub quick_prompt_hitboxes: Vec<(Rect, usize)>,
    pub detach_context_area: Option<Rect>,
    pub sidebar_detach_area: Option<Rect>,
    pub max_scroll: u16,
    pub effective_scroll_from_bottom: u16,
}

/// Borrowed view state passed into `render_chat_view`.
pub struct ChatRenderState<'a> {
    pub messages: &'a [ChatMessage],
    pub input: &'a str,
    pub cursor: usize,
    pub input_focused: bool,
    pub in_flight: bool,
    pub focused_context: Option<&'a str>,
    pub scroll_from_bottom: u16,
    pub pinned_scroll_top: Option<u16>,
    pub has_new_below: bool,
    pub anim_frame: u64,
}

/// Render Tab [7] AI Chat — 68% Conversation & Prompt Input / 32% Live Context Grounding Sidebar
/// (automatically expands conversation to 100% width on narrow screens < 95 columns).
pub fn render_chat_view(
    frame: &mut Frame,
    area: Rect,
    snapshot: &AppSnapshot,
    state: &ChatRenderState<'_>,
) -> ChatLayoutAreas {
    let mut areas = ChatLayoutAreas::default();

    if area.height < 6 || area.width < 24 {
        let msg = Paragraph::new("Terminal too small for AI Chat")
            .style(Style::default().fg(theme::AMBER).bg(theme::BG_APP))
            .alignment(Alignment::Center);
        frame.render_widget(msg, area);
        return areas;
    }

    let show_sidebar = area.width >= 95;
    let (left_area, right_area) = if show_sidebar {
        let cols = Layout::default()
            .direction(LayoutDirection::Horizontal)
            .constraints([Constraint::Percentage(68), Constraint::Percentage(32)])
            .split(area);
        (cols[0], Some(cols[1]))
    } else {
        (area, None)
    };

    let attach_strip_h: u16 = if state.focused_context.is_some() { 1 } else { 0 };
    let input_height = if left_area.height >= 10 { 4 } else { 3 };
    let left_rows = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([
            Constraint::Min(3),
            Constraint::Length(attach_strip_h),
            Constraint::Length(input_height),
        ])
        .split(left_area);

    areas.transcript_area = left_rows[0];
    areas.input_area = left_rows[2];

    render_transcript_panel(frame, left_rows[0], snapshot, state, &mut areas);

    if let Some(ctx) = state.focused_context {
        render_docked_attachment_strip(frame, left_rows[1], ctx);
        areas.detach_context_area = Some(left_rows[1]);
    }

    render_input_panel(frame, left_rows[2], state);

    if let Some(sidebar_rect) = right_area {
        areas.sidebar_detach_area =
            render_context_sidebar(frame, sidebar_rect, snapshot, state.focused_context);
    }

    areas
}

fn render_docked_attachment_strip(frame: &mut Frame, area: Rect, ctx: &str) {
    if area.height == 0 || area.width < 12 {
        return;
    }

    let right_label = if area.width >= 44 {
        " [Ctrl+X] Detach "
    } else {
        " [Ctrl+X] "
    };
    let right_w = (right_label.chars().count() as u16).min(area.width.saturating_sub(12));
    let cols = Layout::default()
        .direction(LayoutDirection::Horizontal)
        .constraints([Constraint::Min(12), Constraint::Length(right_w)])
        .split(area);

    let chip_txt = " ATTACHED ";
    let summary_budget = (cols[0].width as usize)
        .saturating_sub(chip_txt.chars().count() + 2)
        .max(4);
    let left_line = Line::from(vec![
        Span::styled(
            chip_txt,
            Style::default()
                .fg(theme::BG_APP)
                .bg(theme::MAGENTA)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" ", Style::default().bg(theme::MAGENTA_BG)),
        Span::styled(
            theme::truncate(ctx, summary_budget),
            Style::default()
                .fg(theme::CYAN_BRIGHT)
                .bg(theme::MAGENTA_BG)
                .add_modifier(Modifier::BOLD),
        ),
    ]);

    frame.render_widget(
        Paragraph::new(left_line).style(Style::default().bg(theme::MAGENTA_BG)),
        cols[0],
    );
    frame.render_widget(
        Paragraph::new(Span::styled(
            right_label,
            Style::default()
                .fg(theme::AMBER)
                .bg(theme::MAGENTA_BG)
                .add_modifier(Modifier::BOLD),
        ))
        .alignment(Alignment::Right)
        .style(Style::default().bg(theme::MAGENTA_BG)),
        cols[1],
    );
}

// ---------------------------------------------------------------------------
// Left Top: Conversation Transcript & Empty Welcome Card
// ---------------------------------------------------------------------------

fn render_transcript_panel(
    frame: &mut Frame,
    area: Rect,
    snapshot: &AppSnapshot,
    state: &ChatRenderState<'_>,
    areas: &mut ChatLayoutAreas,
) {
    let ai = &snapshot.ai_status;
    let model = theme::short_model_name(&ai.model_name);
    let (ai_fg, ai_bg) = theme::ai_state_style(ai.state);

    let mut title_spans = vec![
        Span::styled(
            " * ",
            Style::default()
                .fg(theme::CYAN_BRIGHT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "NetWatch Analyst Chat ",
            Style::default()
                .fg(theme::TEXT_BRIGHT)
                .add_modifier(Modifier::BOLD),
        ),
    ];

    let (status_label, status_short, status_style) = if state.in_flight {
        let pulse = spinner_glyph(state.anim_frame);
        (
            format!(" {} {} • THINKING ", pulse, model),
            format!(" {} THINKING ", pulse),
            Style::default()
                .fg(theme::CYAN_BRIGHT)
                .bg(theme::CYAN_BG)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        let (full, short) = match ai.state {
            AiEngineState::ReadyIdle => (format!(" {} • READY ", model), " READY ".to_string()),
            AiEngineState::Assessing => (format!(" {} • BUSY ", model), " BUSY ".to_string()),
            AiEngineState::Downloading => {
                let detail_txt = ai
                    .status_detail
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|d| {
                        let clean = d
                            .strip_prefix("Downloading ")
                            .or_else(|| d.strip_prefix("downloading "))
                            .or_else(|| d.strip_prefix("DOWNLOADING "))
                            .unwrap_or(d);
                        format!(" {} • DOWNLOADING {} ", model, theme::truncate(clean, 16))
                    })
                    .unwrap_or_else(|| format!(" {} • DOWNLOADING ", model));
                (detail_txt, " DOWNLOADING ".to_string())
            }
            AiEngineState::Starting => {
                (format!(" {} • STARTING ", model), " STARTING ".to_string())
            }
            AiEngineState::DegradedHeuristicsOnly => (
                " OFFLINE (HEURISTICS) ".to_string(),
                " OFFLINE ".to_string(),
            ),
            AiEngineState::Disabled => (" AI DISABLED ".to_string(), " DISABLED ".to_string()),
        };
        (
            full,
            short,
            Style::default()
                .fg(ai_fg)
                .bg(ai_bg)
                .add_modifier(Modifier::BOLD),
        )
    };

    let is_scrolled = state.scroll_from_bottom > 0 || state.pinned_scroll_top.is_some();
    let title_budget = area.width.saturating_sub(2) as usize;
    let base_prefix_len: usize = title_spans
        .iter()
        .map(|s| s.content.chars().count())
        .sum();
    let scroll_badge_text = if state.has_new_below {
        Some(" ↓ NEW MSG [G/End] ")
    } else if is_scrolled {
        Some(" ↑ SCROLLED ")
    } else {
        None
    };

    let badge_extra = scroll_badge_text
        .map(|b| 1 + b.chars().count())
        .unwrap_or(0);
    let chosen_status = if base_prefix_len + status_label.chars().count() + badge_extra + 1 <= title_budget {
        status_label
    } else {
        status_short
    };
    title_spans.push(Span::styled(chosen_status, status_style));

    if let Some(badge) = scroll_badge_text {
        title_spans.push(Span::raw(" "));
        let badge_style = if state.has_new_below {
            Style::default()
                .fg(theme::BG_APP)
                .bg(theme::AMBER)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
                .fg(theme::AMBER)
                .bg(theme::AMBER_BG)
                .add_modifier(Modifier::BOLD)
        };
        title_spans.push(Span::styled(badge, badge_style));
    }
    title_spans.push(Span::raw(" "));

    let (border_color, title_bg) = if state.has_new_below {
        (theme::AMBER, theme::BG_TITLE_WARN)
    } else if state.in_flight {
        (theme::INDIGO, theme::BG_TITLE_PRIMARY)
    } else if !state.input_focused {
        (theme::BORDER_FOCUS, theme::BG_TITLE_FOCUS)
    } else {
        (theme::BORDER_DIM, theme::BG_TITLE_PRIMARY)
    };

    let block = Block::default()
        .title(theme::solid_title_line(Line::from(title_spans), title_bg))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(theme::BG_SURFACE).fg(theme::TEXT_PRIMARY))
        .padding(Padding::horizontal(1));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width < 8 {
        return;
    }

    let content_area = inner;

    if state.messages.is_empty() && !state.in_flight {
        render_welcome_state(frame, content_area, snapshot, state.focused_context, areas);
        areas.max_scroll = 0;
        areas.effective_scroll_from_bottom = 0;
        return;
    }

    let wrap_w = (content_area.width as usize).max(16);
    let lines = build_transcript_lines(state.messages, state.in_flight, state.anim_frame, wrap_w);

    let total_lines = lines.len();
    let view_h = content_area.height as usize;
    let max_scroll = total_lines.saturating_sub(view_h);
    let max_scroll_u16 = max_scroll.min(u16::MAX as usize) as u16;
    areas.max_scroll = max_scroll_u16;

    let (scroll_top, effective_from_bottom) = if let Some(pinned_top) = state.pinned_scroll_top {
        let top = pinned_top.min(max_scroll_u16);
        (top, max_scroll_u16.saturating_sub(top))
    } else {
        let clamped_from_bottom = state.scroll_from_bottom.min(max_scroll_u16);
        (
            max_scroll_u16.saturating_sub(clamped_from_bottom),
            clamped_from_bottom,
        )
    };
    areas.effective_scroll_from_bottom = effective_from_bottom;

    let paragraph = Paragraph::new(lines).scroll((scroll_top, 0));
    frame.render_widget(paragraph, content_area);

    if total_lines > view_h {
        let mut sb_state = ScrollbarState::new(max_scroll.saturating_add(1))
            .position(scroll_top as usize)
            .viewport_content_length(view_h);
        let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .thumb_symbol("┃")
            .track_symbol(Some("│"))
            .begin_symbol(None)
            .end_symbol(None)
            .thumb_style(Style::default().fg(if effective_from_bottom > 0 {
                theme::AMBER
            } else {
                theme::CYAN
            }))
            .track_style(Style::default().fg(theme::BORDER_DIM));
        frame.render_stateful_widget(
            scrollbar,
            area.inner(Margin {
                vertical: 1,
                horizontal: 0,
            }),
            &mut sb_state,
        );
    }
}

fn render_welcome_state(
    frame: &mut Frame,
    area: Rect,
    snapshot: &AppSnapshot,
    focused_context: Option<&str>,
    areas: &mut ChatLayoutAreas,
) {
    let w = area.width as usize;
    let is_downloading = snapshot.ai_status.state == AiEngineState::Downloading;
    let compact = area.height < 22
        || ((focused_context.is_some() || is_downloading) && area.height < 26);
    let mut lines: Vec<Line<'static>> = Vec::new();
    let mut prompt_row_indices: Vec<(usize, usize)> = Vec::new();

    if !compact {
        lines.push(Line::from(""));
    }

    lines.push(Line::from(vec![
        Span::styled(
            "* ",
            Style::default()
                .fg(theme::CYAN_BRIGHT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "Interactive Local Network Security Analyst",
            Style::default()
                .fg(theme::TEXT_BRIGHT)
                .add_modifier(Modifier::BOLD),
        ),
    ]));

    let intro = format!(
        "Powered by {} locally with live tools to query errors, threat queue, endpoints, live stream, activity log, IP intel (RDAP/ASN), and web search.",
        theme::short_model_name(&snapshot.ai_status.model_name)
    );
    for wrapped in wrap_text(&intro, w.saturating_sub(2).max(16)) {
        lines.push(Line::from(Span::styled(
            format!("  {}", wrapped),
            Style::default().fg(theme::TEXT_SECONDARY),
        )));
    }

    if is_downloading {
        let progress = snapshot
            .ai_status
            .status_detail
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Downloading GGUF model weights...");
        let cache_dir = snapshot
            .ai_status
            .model_cache_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| default_model_download_dir().to_string_lossy().to_string());

        if !compact {
            lines.push(Line::from(""));
        }
        lines.push(Line::from(vec![
            Span::styled(
                " DOWNLOADING MODEL ",
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .bg(theme::BG_TITLE_FOCUS)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
            Span::styled(
                theme::truncate(progress, w.saturating_sub(20).max(10)),
                Style::default()
                    .fg(theme::CYAN_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("  Download folder: ", Style::default().fg(theme::TEXT_SECONDARY)),
            Span::styled(
                theme::truncate(&cache_dir, w.saturating_sub(19).max(10)),
                Style::default().fg(theme::TEXT_PRIMARY),
            ),
        ]));
    }

    if let Some(ctx) = focused_context {
        if !compact {
            lines.push(Line::from(""));
        }
        lines.push(Line::from(vec![
            Span::styled(
                " @ Focused Item Attached ",
                Style::default()
                    .fg(theme::BG_APP)
                    .bg(theme::MAGENTA)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "  (included automatically with your question)",
                Style::default().fg(theme::TEXT_SECONDARY),
            ),
        ]));
        for wrapped in wrap_text(ctx, w.saturating_sub(4).max(16)).into_iter().take(2) {
            lines.push(Line::from(Span::styled(
                format!("  {}", wrapped),
                Style::default().fg(theme::CYAN_BRIGHT),
            )));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled(
            "Quick Prompts ",
            Style::default()
                .fg(theme::CYAN)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "(press F1–F4 or click to run immediately):",
            Style::default().fg(theme::TEXT_MUTED),
        ),
    ]));

    if !compact {
        lines.push(Line::from(""));
    }

    let prompt_text_w = w.saturating_sub(12).max(16);
    for (idx, (key, prompt)) in QUICK_PROMPTS.iter().enumerate() {
        let row_idx = lines.len();
        prompt_row_indices.push((row_idx, idx));

        lines.push(Line::from(vec![
            Span::raw("  "),
            Span::styled(
                format!(" [{}] ", key),
                Style::default()
                    .fg(theme::BG_APP)
                    .bg(theme::CYAN)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
            Span::styled(
                theme::truncate(prompt, prompt_text_w),
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));

        if !compact && idx + 1 < QUICK_PROMPTS.len() {
            lines.push(Line::from(""));
        }
    }

    if !compact && lines.len() + 2 < area.height as usize {
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled("  Tip: ", Style::default().fg(theme::EMERALD).add_modifier(Modifier::BOLD)),
            Span::styled(
                "Press ",
                Style::default().fg(theme::TEXT_MUTED),
            ),
            Span::styled(
                "[m]",
                Style::default()
                    .fg(theme::CYAN_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                " on Tabs [2]–[6] to attach any connection, IP, or error directly here.",
                Style::default().fg(theme::TEXT_MUTED),
            ),
        ]));
    }

    // Record clickable hitboxes for every visible quick prompt row.
    areas.quick_prompt_hitboxes.clear();
    for (row_offset, prompt_idx) in prompt_row_indices {
        if row_offset < area.height as usize {
            areas.quick_prompt_hitboxes.push((
                Rect {
                    x: area.x,
                    y: area.y.saturating_add(row_offset as u16),
                    width: area.width,
                    height: 1,
                },
                prompt_idx,
            ));
        }
    }

    frame.render_widget(Paragraph::new(lines), area);
}

fn pad_card_line(mut spans: Vec<Span<'static>>, card_bg: Color, width: usize) -> Line<'static> {
    let used: usize = spans.iter().map(|s| s.content.chars().count()).sum();
    for s in &mut spans {
        if s.style.bg.is_none() {
            s.style = s.style.bg(card_bg);
        }
    }
    if used < width {
        spans.push(Span::styled(
            " ".repeat(width - used),
            Style::default().bg(card_bg),
        ));
    }
    Line::from(spans)
}

fn pad_card_header(
    mut left_spans: Vec<Span<'static>>,
    right_ts: &str,
    card_bg: Color,
    width: usize,
) -> Line<'static> {
    let left_used: usize = left_spans.iter().map(|s| s.content.chars().count()).sum();
    let ts_text = format!("{} ", right_ts);
    let ts_len = ts_text.chars().count();
    if left_used + 2 + ts_len <= width {
        let gap = width - left_used - ts_len;
        left_spans.push(Span::styled(" ".repeat(gap), Style::default().bg(card_bg)));
        left_spans.push(Span::styled(
            ts_text,
            Style::default().fg(theme::TEXT_MUTED).bg(card_bg),
        ));
    } else {
        left_spans.push(Span::styled(
            format!("  {}", right_ts),
            Style::default().fg(theme::TEXT_MUTED).bg(card_bg),
        ));
    }
    pad_card_line(left_spans, card_bg, width)
}

fn build_transcript_lines(
    messages: &[ChatMessage],
    in_flight: bool,
    anim_frame: u64,
    wrap_width: usize,
) -> Vec<Line<'static>> {
    let mut lines: Vec<Line<'static>> = Vec::new();
    let card_w = wrap_width.max(16);
    let body_w = card_w.saturating_sub(5).max(12);

    for (idx, msg) in messages.iter().enumerate() {
        if idx > 0 {
            // Crisp dark-surface breathing gap between message cards so turns never blur together.
            lines.push(Line::from(""));
        }

        let (card_bg, rail_glyph, body_rail, rail_style, body_style) = match msg.role {
            ChatRole::User => (
                theme::BG_CHAT_USER,
                "┃ ",
                "┃  ",
                Style::default()
                    .fg(theme::CYAN_BRIGHT)
                    .bg(theme::BG_CHAT_USER)
                    .add_modifier(Modifier::BOLD),
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .bg(theme::BG_CHAT_USER),
            ),
            ChatRole::Assistant => (
                theme::BG_CHAT_ASSISTANT,
                "│ ",
                "│  ",
                Style::default()
                    .fg(theme::EMERALD)
                    .bg(theme::BG_CHAT_ASSISTANT)
                    .add_modifier(Modifier::BOLD),
                Style::default()
                    .fg(theme::TEXT_PRIMARY)
                    .bg(theme::BG_CHAT_ASSISTANT),
            ),
            ChatRole::System => (
                theme::BG_CHAT_SYSTEM,
                "┃ ",
                "┃  ",
                Style::default()
                    .fg(theme::AMBER)
                    .bg(theme::BG_CHAT_SYSTEM)
                    .add_modifier(Modifier::BOLD),
                Style::default()
                    .fg(theme::AMBER)
                    .bg(theme::BG_CHAT_SYSTEM),
            ),
        };

        let ts = theme::format_hms(msg.timestamp);
        match msg.role {
            ChatRole::User => {
                lines.push(pad_card_header(
                    vec![
                        Span::styled(rail_glyph, rail_style),
                        Span::styled(
                            " > YOU ",
                            Style::default()
                                .fg(theme::BG_APP)
                                .bg(theme::CYAN_BRIGHT)
                                .add_modifier(Modifier::BOLD),
                        ),
                    ],
                    &ts,
                    card_bg,
                    card_w,
                ));
                if let Some(att) = &msg.attached_item {
                    let first_w = body_w.saturating_sub(14).max(10);
                    let wrapped_att = wrap_text(att, first_w);
                    for (a_idx, seg) in wrapped_att.into_iter().take(4).enumerate() {
                        if a_idx == 0 {
                            lines.push(pad_card_line(
                                vec![
                                    Span::styled(body_rail, rail_style),
                                    Span::styled(
                                        " @ ATTACHED ",
                                        Style::default()
                                            .fg(theme::BG_APP)
                                            .bg(theme::MAGENTA)
                                            .add_modifier(Modifier::BOLD),
                                    ),
                                    Span::styled(" ", Style::default().bg(card_bg)),
                                    Span::styled(
                                        seg,
                                        Style::default()
                                            .fg(theme::CYAN_BRIGHT)
                                            .bg(card_bg)
                                            .add_modifier(Modifier::BOLD),
                                    ),
                                ],
                                card_bg,
                                card_w,
                            ));
                        } else {
                            lines.push(pad_card_line(
                                vec![
                                    Span::styled(body_rail, rail_style),
                                    Span::styled(
                                        format!("             {}", seg),
                                        Style::default().fg(theme::CYAN_BRIGHT).bg(card_bg),
                                    ),
                                ],
                                card_bg,
                                card_w,
                            ));
                        }
                    }
                }
            }
            ChatRole::Assistant => {
                let mut spans = vec![
                    Span::styled(rail_glyph, rail_style),
                    Span::styled(
                        " * NETWATCH ",
                        Style::default()
                            .fg(theme::BG_APP)
                            .bg(theme::EMERALD)
                            .add_modifier(Modifier::BOLD),
                    ),
                ];
                if let Some(ms) = msg.latency_ms {
                    spans.push(Span::styled(
                        format!("  ({})", format_latency(ms)),
                        Style::default().fg(theme::INDIGO).bg(card_bg),
                    ));
                }

                if msg.tools_used.is_empty() {
                    lines.push(pad_card_header(spans, &ts, card_bg, card_w));
                } else {
                    let badge_text = format!("[tools: {}]", msg.tools_used.join(", "));
                    let badge_style = Style::default()
                        .fg(theme::TEAL)
                        .bg(theme::CYAN_BG)
                        .add_modifier(Modifier::BOLD);
                    let header_len: usize =
                        spans.iter().map(|s| s.content.chars().count()).sum();
                    let badge_len = badge_text.chars().count();
                    let ts_reserve = ts.chars().count() + 3;

                    if header_len + 2 + badge_len + ts_reserve <= card_w {
                        spans.push(Span::styled("  ", Style::default().bg(card_bg)));
                        spans.push(Span::styled(badge_text, badge_style));
                        lines.push(pad_card_header(spans, &ts, card_bg, card_w));
                    } else {
                        lines.push(pad_card_header(spans, &ts, card_bg, card_w));
                        for seg in wrap_text(&badge_text, body_w) {
                            lines.push(pad_card_line(
                                vec![
                                    Span::styled(body_rail, rail_style),
                                    Span::styled(seg, badge_style),
                                ],
                                card_bg,
                                card_w,
                            ));
                        }
                    }
                }
            }
            ChatRole::System => {
                lines.push(pad_card_header(
                    vec![
                        Span::styled(rail_glyph, rail_style),
                        Span::styled(
                            " ! SYSTEM ",
                            Style::default()
                                .fg(theme::BG_APP)
                                .bg(theme::AMBER)
                                .add_modifier(Modifier::BOLD),
                        ),
                    ],
                    &ts,
                    card_bg,
                    card_w,
                ));
            }
        }

        for raw_line in msg.content.lines() {
            let trimmed = raw_line.trim_end();
            if trimmed.is_empty() {
                lines.push(pad_card_line(
                    vec![Span::styled(rail_glyph, rail_style)],
                    card_bg,
                    card_w,
                ));
                continue;
            }

            // Give bullet items clean cyan bullet highlighting & hanging indent inside the card.
            let bullet_rest = trimmed
                .strip_prefix("- ")
                .or_else(|| trimmed.strip_prefix("* "))
                .or_else(|| trimmed.strip_prefix("• "));

            if let Some(rest) = bullet_rest {
                let wrapped = wrap_text(rest, body_w.saturating_sub(2).max(10));
                for (w_idx, seg) in wrapped.into_iter().enumerate() {
                    if w_idx == 0 {
                        lines.push(pad_card_line(
                            vec![
                                Span::styled(body_rail, rail_style),
                                Span::styled(
                                    "• ",
                                    Style::default()
                                        .fg(theme::CYAN_BRIGHT)
                                        .bg(card_bg)
                                        .add_modifier(Modifier::BOLD),
                                ),
                                Span::styled(seg, body_style),
                            ],
                            card_bg,
                            card_w,
                        ));
                    } else {
                        lines.push(pad_card_line(
                            vec![
                                Span::styled(body_rail, rail_style),
                                Span::styled("  ", Style::default().bg(card_bg)),
                                Span::styled(seg, body_style),
                            ],
                            card_bg,
                            card_w,
                        ));
                    }
                }
            } else {
                for seg in wrap_text(trimmed, body_w) {
                    lines.push(pad_card_line(
                        vec![
                            Span::styled(body_rail, rail_style),
                            Span::styled(seg, body_style),
                        ],
                        card_bg,
                        card_w,
                    ));
                }
            }
        }
    }

    if in_flight {
        if !messages.is_empty() {
            lines.push(Line::from(""));
        }
        let wave = match anim_frame % 4 {
            0 => ".  ",
            1 => ".. ",
            2 => "...",
            _ => " ..",
        };
        let card_bg = theme::BG_CHAT_ASSISTANT;
        let rail_style = Style::default()
            .fg(theme::EMERALD)
            .bg(card_bg)
            .add_modifier(Modifier::BOLD);
        lines.push(pad_card_line(
            vec![
                Span::styled("│ ", rail_style),
                Span::styled(
                    " * NETWATCH ",
                    Style::default()
                        .fg(theme::BG_APP)
                        .bg(theme::EMERALD)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled("  ", Style::default().bg(card_bg)),
                Span::styled(
                    "● Analyzing live telemetry...",
                    Style::default()
                        .fg(theme::CYAN_BRIGHT)
                        .bg(card_bg)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("  [{}]", wave),
                    Style::default().fg(theme::INDIGO).bg(card_bg),
                ),
            ],
            card_bg,
            card_w,
        ));
    }

    lines
}

// ---------------------------------------------------------------------------
// Left Bottom: Prompt Input Box (Height 4)
// ---------------------------------------------------------------------------

fn render_input_panel(frame: &mut Frame, area: Rect, state: &ChatRenderState<'_>) {
    let border_color = if state.input_focused {
        theme::CYAN_BRIGHT
    } else {
        theme::BORDER_DIM
    };

    let mut title_spans = vec![
        Span::styled(
            " > ",
            Style::default()
                .fg(if state.input_focused {
                    theme::TEXT_BRIGHT
                } else {
                    theme::TEXT_MUTED
                })
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "Ask NetWatch ",
            Style::default()
                .fg(theme::TEXT_BRIGHT)
                .add_modifier(Modifier::BOLD),
        ),
    ];

    if state.input_focused {
        title_spans.push(Span::styled(
            " INSERT ",
            Style::default()
                .fg(theme::BG_APP)
                .bg(theme::CYAN)
                .add_modifier(Modifier::BOLD),
        ));
    } else {
        title_spans.push(Span::styled(
            " NAV ",
            Style::default()
                .fg(theme::TEXT_SECONDARY)
                .bg(theme::BG_CHIP)
                .add_modifier(Modifier::BOLD),
        ));
    }

    if state.focused_context.is_some() {
        title_spans.push(Span::raw(" "));
        title_spans.push(Span::styled(
            " @ 1 ATTACHED ",
            Style::default()
                .fg(theme::BG_APP)
                .bg(theme::MAGENTA)
                .add_modifier(Modifier::BOLD),
        ));
    } else if !state.in_flight && area.width >= 60 {
        title_spans.push(Span::raw(" "));
        title_spans.push(Span::styled(
            " No attachment ([m] on Tabs 2-6) ",
            Style::default()
                .fg(theme::TEXT_SECONDARY)
                .bg(theme::BG_TITLE_MUTED),
        ));
    }

    if state.in_flight {
        title_spans.push(Span::raw(" "));
        title_spans.push(Span::styled(
            " Waiting for response... ",
            Style::default()
                .fg(theme::AMBER)
                .bg(theme::AMBER_BG)
                .add_modifier(Modifier::BOLD),
        ));
    }
    title_spans.push(Span::raw(" "));

    let block = theme::accented_block(Line::from(title_spans), border_color);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width < 6 {
        return;
    }

    let prompt_w = (inner.width as usize).saturating_sub(3).max(4);
    let mut lines: Vec<Line<'static>> = Vec::with_capacity(2);

    if state.input.is_empty() {
        let placeholder = if state.focused_context.is_some() {
            "Ask about the attached item or live telemetry... (Enter to send, Ctrl+X to detach)"
        } else {
            "Ask anything about traffic, IPs, errors... (No attachment — press [m] on Tabs 2-6)"
        };
        if state.input_focused {
            lines.push(Line::from(vec![
                Span::styled(
                    "> ",
                    Style::default()
                        .fg(theme::CYAN_BRIGHT)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled("█", Style::default().fg(theme::CYAN_BRIGHT)),
                Span::styled(
                    format!(" {}", theme::truncate(placeholder, prompt_w.saturating_sub(2))),
                    Style::default().fg(theme::TEXT_MUTED),
                ),
            ]));
        } else {
            lines.push(Line::from(vec![
                Span::styled("> ", Style::default().fg(theme::TEXT_MUTED)),
                Span::styled(
                    theme::truncate(placeholder, prompt_w),
                    Style::default().fg(theme::TEXT_MUTED),
                ),
            ]));
        }
    } else {
        lines.push(build_editable_input_line(
            state.input,
            state.cursor,
            state.input_focused,
            prompt_w,
        ));
    }

    if inner.height >= 2 {
        let hint_line = if state.in_flight {
            Line::from(vec![
                Span::styled("  ● ", Style::default().fg(theme::AMBER)),
                Span::styled(
                    theme::truncate(
                        "Waiting for response... (you may draft your next prompt; Enter unlocks on reply)",
                        (inner.width as usize).saturating_sub(4),
                    ),
                    Style::default().fg(theme::AMBER),
                ),
            ])
        } else if state.input_focused {
            Line::from(Span::styled(
                theme::truncate(
                    "  Enter: Send • Esc: Nav Mode • F1–F4: Quick Ask • ↑/↓: Scroll • Ctrl+L: Clear",
                    inner.width as usize,
                ),
                Style::default().fg(theme::TEXT_MUTED),
            ))
        } else {
            Line::from(Span::styled(
                theme::truncate(
                    "  NAV mode: press [i] or [Enter] to type • [j/k] scroll • [1–7] switch tabs",
                    inner.width as usize,
                ),
                Style::default().fg(theme::TEXT_SECONDARY),
            ))
        };
        lines.push(hint_line);
    }

    frame.render_widget(Paragraph::new(lines), inner);
}

/// Build the visible horizontal viewport around `cursor` (character index) safely for UTF-8 text.
fn build_editable_input_line(
    input: &str,
    cursor: usize,
    focused: bool,
    max_cols: usize,
) -> Line<'static> {
    let chars: Vec<char> = input.chars().collect();
    let total = chars.len();
    let cur = cursor.min(total);
    let visible_cap = max_cols.max(4);

    // Keep cursor comfortably within [start, start + visible_cap).
    let start = if cur >= visible_cap {
        cur.saturating_sub(visible_cap - 1)
    } else {
        0
    };
    let end = (start + visible_cap).min(total);

    let prefix_color = if focused {
        theme::CYAN_BRIGHT
    } else {
        theme::TEXT_MUTED
    };

    let mut spans = vec![Span::styled(
        "> ",
        Style::default()
            .fg(prefix_color)
            .add_modifier(Modifier::BOLD),
    )];

    if focused {
        let before: String = chars[start..cur].iter().collect();
        if !before.is_empty() {
            spans.push(Span::styled(before, Style::default().fg(theme::TEXT_PRIMARY)));
        }

        if cur < end {
            let under: String = chars[cur..cur + 1].iter().collect();
            spans.push(Span::styled(
                under,
                Style::default()
                    .fg(theme::BG_APP)
                    .bg(theme::CYAN_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ));
            let after: String = chars[cur + 1..end].iter().collect();
            if !after.is_empty() {
                spans.push(Span::styled(after, Style::default().fg(theme::TEXT_PRIMARY)));
            }
        } else {
            spans.push(Span::styled("█", Style::default().fg(theme::CYAN_BRIGHT)));
        }
    } else {
        let visible: String = chars[start..end].iter().collect();
        spans.push(Span::styled(visible, Style::default().fg(theme::TEXT_SECONDARY)));
    }

    Line::from(spans)
}

// ---------------------------------------------------------------------------
// Right Sidebar (32%): Live Context Grounding Panel
// ---------------------------------------------------------------------------

fn render_context_sidebar(
    frame: &mut Frame,
    area: Rect,
    snapshot: &AppSnapshot,
    focused_context: Option<&str>,
) -> Option<Rect> {
    if area.width < 18 || area.height < 10 {
        return None;
    }

    let has_focus = focused_context.is_some();
    let tight = area.height < 28;
    let inner_w = (area.width as usize).saturating_sub(4).max(10);
    let tool_lines = build_tools_capability_lines(inner_w);
    let tools_card_h = (tool_lines.len() as u16).saturating_add(2);

    let focus_h: u16 = if has_focus {
        if tight { 5 } else { 6 }
    } else {
        0
    };
    let kpi_h: u16 = 6;
    let queue_min_h: u16 = if tight { 4 } else { 7 };
    let errors_h: u16 = if tight { 4 } else { 6 };
    let controls_h: u16 = if tight { 4 } else { 5 };
    let base_min = focus_h + kpi_h + queue_min_h + errors_h + controls_h;
    let show_tools_card = area.height >= base_min.saturating_add(tools_card_h);

    let mut constraints: Vec<Constraint> = Vec::with_capacity(6);
    if has_focus {
        constraints.push(Constraint::Length(focus_h));
    }
    constraints.push(Constraint::Length(kpi_h)); // Live Snapshot KPIs
    if show_tools_card {
        constraints.push(Constraint::Length(tools_card_h)); // AI Capabilities / Tools
    }
    constraints.push(Constraint::Min(queue_min_h)); // Top 5 Priority Queue
    constraints.push(Constraint::Length(errors_h)); // Top 4 Error Categories
    constraints.push(Constraint::Length(controls_h)); // Quick Controls

    let chunks = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints(constraints)
        .split(area);

    let mut idx = 0usize;
    let mut detach_rect = None;

    if let Some(ctx) = focused_context {
        render_focused_item_card(frame, chunks[idx], ctx);
        detach_rect = Some(chunks[idx]);
        idx += 1;
    }

    render_snapshot_kpi_card(frame, chunks[idx], snapshot);
    idx += 1;

    if show_tools_card {
        render_capabilities_card(frame, chunks[idx], tool_lines);
        idx += 1;
    }

    render_top_queue_card(frame, chunks[idx], snapshot);
    idx += 1;

    render_top_errors_card(frame, chunks[idx], snapshot);
    idx += 1;

    render_controls_card(frame, chunks[idx], has_focus);

    detach_rect
}

fn render_focused_item_card(frame: &mut Frame, area: Rect, ctx: &str) {
    let block = Block::default()
        .title(theme::solid_title_line(
            Line::from(vec![
                Span::styled(
                    " @ ",
                    Style::default()
                        .fg(theme::MAGENTA)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "Focused Item ",
                    Style::default()
                        .fg(theme::TEXT_BRIGHT)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "[Ctrl+X] ",
                    Style::default()
                        .fg(theme::AMBER)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            theme::MAGENTA_BG,
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(theme::MAGENTA))
        .style(Style::default().bg(theme::BG_SURFACE).fg(theme::TEXT_PRIMARY))
        .padding(Padding::horizontal(1));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width < 6 {
        return;
    }

    let wrapped = wrap_text(ctx, inner.width as usize);
    let lines: Vec<Line<'static>> = wrapped
        .into_iter()
        .take(inner.height as usize)
        .map(|s| Line::from(Span::styled(s, Style::default().fg(theme::CYAN_BRIGHT))))
        .collect();
    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_snapshot_kpi_card(frame: &mut Frame, area: Rect, snapshot: &AppSnapshot) {
    let block = theme::accented_block(
        Line::from(vec![
            Span::styled(" * ", Style::default().fg(theme::CYAN)),
            Span::styled(
                "Live Context Sent ",
                Style::default()
                    .fg(theme::TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        theme::CYAN,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width < 8 {
        return;
    }

    let vc = &snapshot.verdict_counts;
    let unverified = vc.unverified + vc.pending_ai;
    let ai = &snapshot.ai_status;
    let model_short = theme::short_model_name(&ai.model_name);
    let err_count = snapshot.errors.len();
    let stream_count = snapshot.live_stream.len();
    let wide = inner.width >= 34;

    let queue_err_line = if wide {
        Line::from(vec![
            Span::styled("Q: ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                format!("{}T", vc.threat),
                Style::default()
                    .fg(if vc.threat > 0 { theme::CRIMSON } else { theme::TEXT_MUTED })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" / ", Style::default().fg(theme::BORDER_DIM)),
            Span::styled(
                format!("{}S", vc.suspicious),
                Style::default()
                    .fg(if vc.suspicious > 0 { theme::ORANGE } else { theme::TEXT_MUTED })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" / ", Style::default().fg(theme::BORDER_DIM)),
            Span::styled(
                format!("{}U", unverified),
                Style::default()
                    .fg(if unverified > 0 { theme::AMBER } else { theme::TEXT_MUTED })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" • Errors ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                theme::format_count(err_count as u64),
                Style::default()
                    .fg(if err_count == 0 {
                        theme::EMERALD
                    } else {
                        theme::CRIMSON
                    })
                    .add_modifier(Modifier::BOLD),
            ),
        ])
    } else {
        Line::from(vec![
            Span::styled("Q:", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                format!("{}T", vc.threat),
                Style::default()
                    .fg(if vc.threat > 0 { theme::CRIMSON } else { theme::TEXT_MUTED })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("/", Style::default().fg(theme::BORDER_DIM)),
            Span::styled(
                format!("{}S", vc.suspicious),
                Style::default()
                    .fg(if vc.suspicious > 0 { theme::ORANGE } else { theme::TEXT_MUTED })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("/", Style::default().fg(theme::BORDER_DIM)),
            Span::styled(
                format!("{}U", unverified),
                Style::default()
                    .fg(if unverified > 0 { theme::AMBER } else { theme::TEXT_MUTED })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" • Err ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                theme::format_count(err_count as u64),
                Style::default()
                    .fg(if err_count == 0 {
                        theme::EMERALD
                    } else {
                        theme::CRIMSON
                    })
                    .add_modifier(Modifier::BOLD),
            ),
        ])
    };

    let hosts_stream_line = if wide {
        Line::from(vec![
            Span::styled("Hosts ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                format!("{} orig", snapshot.origins.len()),
                Style::default().fg(theme::CYAN_BRIGHT),
            ),
            Span::styled("/", Style::default().fg(theme::BORDER_DIM)),
            Span::styled(
                format!("{} dest", snapshot.destinations.len()),
                Style::default().fg(theme::EMERALD),
            ),
            Span::styled(" • Stream ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                theme::format_count(stream_count as u64),
                Style::default()
                    .fg(theme::TEAL)
                    .add_modifier(Modifier::BOLD),
            ),
        ])
    } else {
        Line::from(vec![
            Span::styled("Hosts ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                format!("{}o", snapshot.origins.len()),
                Style::default().fg(theme::CYAN_BRIGHT),
            ),
            Span::styled("/", Style::default().fg(theme::BORDER_DIM)),
            Span::styled(
                format!("{}d", snapshot.destinations.len()),
                Style::default().fg(theme::EMERALD),
            ),
            Span::styled(" • Stream ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                theme::format_count(stream_count as u64),
                Style::default()
                    .fg(theme::TEAL)
                    .add_modifier(Modifier::BOLD),
            ),
        ])
    };

    let ai_line = if ai.state == AiEngineState::Downloading {
        Line::from(vec![
            Span::styled("AI ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                theme::truncate(&model_short, (inner.width as usize).saturating_sub(18).max(6)),
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                " • DOWNLOADING",
                Style::default()
                    .fg(theme::CYAN_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        ])
    } else {
        Line::from(vec![
            Span::styled("AI ", Style::default().fg(theme::TEXT_MUTED)),
            Span::styled(
                theme::truncate(&model_short, (inner.width as usize).saturating_sub(14).max(6)),
                Style::default()
                    .fg(theme::INDIGO)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(" • {}ms", ai.avg_latency_ms),
                Style::default().fg(theme::TEXT_SECONDARY),
            ),
        ])
    };

    let lines = vec![
        Line::from(vec![
            Span::styled("Mode ", Style::default().fg(theme::TEXT_MUTED)),
            theme::capture_mode_pill(snapshot.capture_mode),
        ]),
        queue_err_line,
        hosts_stream_line,
        ai_line,
    ];

    frame.render_widget(Paragraph::new(lines), inner);
}

fn build_tools_capability_lines(max_width: usize) -> Vec<Line<'static>> {
    let cap = max_width.max(10);
    let mut lines: Vec<Line<'static>> = Vec::new();
    let mut spans: Vec<Span<'static>> = vec![Span::styled(
        "Tools: ",
        Style::default()
            .fg(theme::TEAL)
            .add_modifier(Modifier::BOLD),
    )];
    let mut cur_len = "Tools: ".chars().count();
    let mut items_on_line = 0usize;

    for item in AI_TOOL_CAPABILITIES {
        let item_len = item.chars().count();
        let sep_len = if items_on_line > 0 { 3 } else { 0 };
        let needed = sep_len + item_len;

        if items_on_line > 0 && cur_len + needed > cap {
            lines.push(Line::from(std::mem::take(&mut spans)));
            cur_len = 0;
            items_on_line = 0;
        }

        if items_on_line > 0 {
            spans.push(Span::styled(" | ", Style::default().fg(theme::BORDER_DIM)));
            cur_len += 3;
        }

        let item_color = if matches!(item, "IP Intel" | "Web Search") {
            theme::CYAN_BRIGHT
        } else {
            theme::TEXT_PRIMARY
        };
        spans.push(Span::styled(item, Style::default().fg(item_color)));
        cur_len += item_len;
        items_on_line += 1;
    }

    if !spans.is_empty() {
        lines.push(Line::from(spans));
    }

    lines
}

fn render_capabilities_card(frame: &mut Frame, area: Rect, lines: Vec<Line<'static>>) {
    let block = theme::accented_block(
        Line::from(vec![
            Span::styled(" * ", Style::default().fg(theme::TEAL)),
            Span::styled(
                "AI Capabilities ",
                Style::default()
                    .fg(theme::TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        theme::TEAL,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width < 8 {
        return;
    }

    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_top_queue_card(frame: &mut Frame, area: Rect, snapshot: &AppSnapshot) {
    let has_threat = snapshot.verdict_counts.threat > 0;
    let border = if has_threat {
        theme::CRIMSON
    } else {
        theme::BORDER_DIM
    };
    let block = theme::accented_block(
        Line::from(vec![
            Span::styled(
                " ● ",
                Style::default().fg(if has_threat {
                    theme::TEXT_BRIGHT
                } else {
                    theme::CRIMSON
                }),
            ),
            Span::styled(
                "Priority Queue ",
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        border,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width < 8 {
        return;
    }

    let mut items: Vec<&QueueItem> = snapshot
        .queue
        .iter()
        .filter(|q| q.verdict != TrustVerdict::Dismissed)
        .collect();
    items.sort_by(|a, b| {
        b.verdict
            .severity_rank()
            .cmp(&a.verdict.severity_rank())
            .then_with(|| b.risk_score.cmp(&a.risk_score))
            .then_with(|| b.last_seen.cmp(&a.last_seen))
            .then_with(|| a.id.cmp(&b.id))
    });

    if items.is_empty() {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "No active queue items",
                Style::default().fg(theme::TEXT_MUTED),
            ))),
            inner,
        );
        return;
    }

    let limit = (inner.height as usize).min(5);
    let label_budget = (inner.width as usize).saturating_sub(10).max(6);

    let lines: Vec<Line<'static>> = items
        .into_iter()
        .take(limit)
        .map(|q| {
            let color = theme::verdict_color(q.verdict);
            let target = q
                .hostname
                .as_deref()
                .filter(|h| !h.is_empty())
                .map(|h| format!("{}:{}", h, q.destination_port))
                .unwrap_or_else(|| format!("{}:{}", q.destination_ip, q.destination_port));
            let proc_tag = q
                .process
                .as_ref()
                .map(|p| format!(" {}", p.name))
                .unwrap_or_default();
            let detail = format!("{}{}", target, proc_tag);

            Line::from(vec![
                Span::styled("● ", Style::default().fg(color)),
                Span::styled(
                    format!("{:>2} ", q.risk_score),
                    Style::default()
                        .fg(theme::risk_color(q.risk_score))
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("#{} ", q.id),
                    Style::default().fg(theme::TEXT_MUTED),
                ),
                Span::styled(
                    theme::truncate(&detail, label_budget),
                    Style::default().fg(theme::TEXT_PRIMARY),
                ),
            ])
        })
        .collect();

    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_top_errors_card(frame: &mut Frame, area: Rect, snapshot: &AppSnapshot) {
    let border = if snapshot.errors.is_empty() {
        theme::BORDER_DIM
    } else {
        theme::AMBER
    };
    let block = theme::accented_block(
        Line::from(vec![
            Span::styled(
                " ! ",
                Style::default().fg(if snapshot.errors.is_empty() {
                    theme::AMBER
                } else {
                    theme::TEXT_BRIGHT
                }),
            ),
            Span::styled(
                "Top Errors ",
                Style::default()
                    .fg(theme::TEXT_BRIGHT)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        border,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width < 8 {
        return;
    }

    let mut counts: Vec<(ErrorKind, u64)> = snapshot
        .error_counts_by_kind
        .iter()
        .filter(|(_, &c)| c > 0)
        .map(|(&k, &c)| (k, c))
        .collect();
    counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.to_string().cmp(&b.0.to_string())));

    if counts.is_empty() {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "No network errors logged",
                Style::default().fg(theme::EMERALD),
            ))),
            inner,
        );
        return;
    }

    let limit = (inner.height as usize).min(4);
    let name_w = (inner.width as usize).saturating_sub(8).max(4);
    let lines: Vec<Line<'static>> = counts
        .into_iter()
        .take(limit)
        .map(|(kind, count)| {
            let color = error_kind_color(kind);
            Line::from(vec![
                Span::styled("▪ ", Style::default().fg(color)),
                Span::styled(
                    format!("{:<width$}", theme::truncate(&kind.to_string(), name_w), width = name_w),
                    Style::default().fg(theme::TEXT_PRIMARY),
                ),
                Span::styled(
                    format!("{:>5}", count),
                    Style::default()
                        .fg(color)
                        .add_modifier(Modifier::BOLD),
                ),
            ])
        })
        .collect();

    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_controls_card(frame: &mut Frame, area: Rect, has_focus: bool) {
    let block = theme::accented_block(
        Line::from(vec![
            Span::styled(" > ", Style::default().fg(theme::INDIGO)),
            Span::styled(
                "Quick Controls ",
                Style::default()
                    .fg(theme::TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        theme::BORDER_DIM,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width < 8 {
        return;
    }

    let k = |txt: &'static str| {
        Span::styled(
            txt,
            Style::default()
                .fg(theme::CYAN_BRIGHT)
                .add_modifier(Modifier::BOLD),
        )
    };
    let v = |txt: &'static str| Span::styled(txt, Style::default().fg(theme::TEXT_SECONDARY));

    let mut lines = vec![
        Line::from(vec![k("Enter"), v(" Send   "), k("F1-F4"), v(" Quick Ask")]),
        Line::from(vec![k("Esc"), v(" Nav Mode "), k("↑/↓"), v(" Scroll")]),
    ];

    if inner.height >= 3 {
        if has_focus {
            lines.push(Line::from(vec![
                k("Ctrl+L"),
                v(" Clear "),
                k("Ctrl+X"),
                v(" Detach"),
            ]));
        } else {
            lines.push(Line::from(vec![
                k("Ctrl+L"),
                v(" Clear "),
                k("[m]"),
                v(" Attach"),
            ]));
        }
    }

    frame.render_widget(Paragraph::new(lines), inner);
}

// ---------------------------------------------------------------------------
// Text Wrapping & Formatting Helpers
// ---------------------------------------------------------------------------

fn format_latency(ms: u64) -> String {
    if ms >= 1000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else {
        format!("{}ms", ms)
    }
}

fn spinner_glyph(frame: u64) -> &'static str {
    const FRAMES: [&str; 4] = ["*", "+", "o", "+"];
    FRAMES[(frame as usize) % FRAMES.len()]
}

fn error_kind_color(kind: ErrorKind) -> Color {
    match kind {
        ErrorKind::PortScanDetected | ErrorKind::TcpFlagAnomaly | ErrorKind::MalformedPacket => {
            theme::CRIMSON
        }
        ErrorKind::TcpReset | ErrorKind::TcpFailedConnect | ErrorKind::HttpServerError => {
            theme::ORANGE
        }
        ErrorKind::DnsNxdomain
        | ErrorKind::DnsServfail
        | ErrorKind::DnsRefused
        | ErrorKind::DnsFormatError => theme::AMBER,
        _ => theme::CYAN,
    }
}

/// UTF-8 safe word wrapper that preserves word boundaries where possible
/// and splits overlong tokens cleanly on character boundaries.
pub fn wrap_text(text: &str, max_width: usize) -> Vec<String> {
    if max_width == 0 {
        return vec![String::new()];
    }
    let mut out: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut current_len = 0usize;

    for word in text.split_whitespace() {
        let word_len = word.chars().count();

        if current_len > 0 && current_len + 1 + word_len <= max_width {
            current.push(' ');
            current.push_str(word);
            current_len += 1 + word_len;
            continue;
        }

        if current_len > 0 {
            out.push(current);
            current = String::new();
        }

        if word_len <= max_width {
            current.push_str(word);
            current_len = word_len;
        } else {
            // Hard-break an overlong single token (e.g. URL, IPv6, file path) on char boundaries.
            let mut chunk = String::new();
            let mut chunk_len = 0usize;
            for ch in word.chars() {
                if chunk_len == max_width {
                    out.push(chunk);
                    chunk = String::new();
                    chunk_len = 0;
                }
                chunk.push(ch);
                chunk_len += 1;
            }
            current = chunk;
            current_len = chunk_len;
        }
    }

    if !current.is_empty() || out.is_empty() {
        out.push(current);
    }

    out
}
