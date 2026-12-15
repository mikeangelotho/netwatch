use anyhow::Result;
use crossterm::event::{self, DisableMouseCapture, EnableMouseCapture, Event};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use netwatch_ai::ai::{self, AiEngineChannels};
use netwatch_ai::capture::{self, CaptureHandle};
use netwatch_ai::catalog::TrafficCatalog;
use netwatch_ai::config::{
    relaunch_as_admin, save_portable_settings, AppConfig, PortableSettings,
};
use netwatch_ai::mcp::{
    self, McpCatalogCommand, McpMutation, McpServerHandle, McpSnapshotHandle,
};
use netwatch_ai::types::{AiChatRequest, AiChatResponse, CaptureEvent};
use netwatch_ai::ui::{FullscreenController, UiCommand, UiState};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use std::io::{self, Stdout};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<Terminal<CrosstermBackend<Stdout>>> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
        let backend = CrosstermBackend::new(stdout);
        let mut terminal = Terminal::new(backend)?;
        terminal.clear()?;
        Ok(terminal)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen, DisableMouseCapture);
    }
}

fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen, DisableMouseCapture);
        default_hook(info);
    }));
}

#[tokio::main]
async fn main() -> Result<()> {
    let loaded = AppConfig::load_with_cli_overrides();
    let mut config = loaded.config;
    let settings = loaded.settings;
    let settings_path = loaded.settings_path;
    let base_dir = loaded.base_dir;
    let mut startup_notice = loaded.notice;

    // Lightweight stdio-to-HTTP MCP bridge mode (`NetWatch.exe --mcp-stdio`) for stdio-only AI harnesses.
    if config.mcp_stdio {
        let target_url = config
            .mcp_url
            .clone()
            .unwrap_or_else(|| format!("http://127.0.0.1:{}/mcp", config.mcp_port));
        return mcp::run_mcp_stdio_bridge(target_url, config.mcp_token.clone()).await;
    }

    // Auto-elevate (or explicit `--admin`) before initializing TUI, capture, or AI server.
    if (config.admin || config.auto_elevate)
        && config.headless_seconds.is_none()
        && !capture::iphelper::is_elevated()
    {
        match relaunch_as_admin(Some(&settings_path)) {
            Ok(()) => return Ok(()),
            Err(err) => {
                startup_notice = Some(format!("{err} — continuing in standard user mode"));
            }
        }
    }

    let (capture_tx, mut capture_rx) = mpsc::channel::<CaptureEvent>(2048);
    let mut capture_handle = capture::start_capture(config.clone(), capture_tx);

    let mut catalog = TrafficCatalog::new(
        &config,
        capture_handle.is_admin,
        capture_handle.initial_mode,
        capture_handle.local_ips.clone(),
    );
    catalog.set_system_dns_servers(capture_handle.dns_servers.clone());

    let mut ai_channels = ai::start_ai_engine(config.clone());
    catalog.update_ai_status(ai_channels.status_rx.borrow().clone());

    let mcp_snapshot = mcp::new_snapshot_handle(catalog.snapshot());
    let mut mcp_handle = mcp::start_mcp_server(&config, Arc::clone(&mcp_snapshot));
    catalog.update_mcp_status(mcp_handle.current_status());
    mcp::publish_snapshot(&mcp_snapshot, Arc::new(catalog.snapshot()));

    if let Some(secs) = config.headless_seconds {
        let result = run_headless(
            secs,
            config.headless_chat.clone(),
            &settings_path,
            &config,
            &mut catalog,
            &mut capture_rx,
            &mut ai_channels,
            &mut mcp_handle,
            &mcp_snapshot,
        )
        .await;
        let _ = catalog.save_state();
        mcp_handle.shutdown();
        capture_handle.shutdown();
        ai_channels.guard.shutdown();
        return result;
    }

    install_panic_hook();
    let _term_guard = TerminalGuard;
    let mut terminal = TerminalGuard::enter()?;

    let tui_result = run_tui(
        &mut terminal,
        &mut config,
        settings,
        settings_path,
        base_dir,
        startup_notice,
        &mut catalog,
        &mut capture_handle,
        &mut capture_rx,
        &mut ai_channels,
        &mut mcp_handle,
        &mcp_snapshot,
    )
    .await;

    let _ = catalog.save_state();
    mcp_handle.shutdown();
    capture_handle.shutdown();
    ai_channels.guard.shutdown();
    drop(terminal);
    drop(_term_guard);

    tui_result
}

fn execute_mcp_catalog_command(
    catalog: &mut TrafficCatalog,
    cmd: McpCatalogCommand,
    ai_tx: Option<&mpsc::Sender<netwatch_ai::types::AiTriageRequest>>,
) -> Option<String> {
    let (toast_opt, result) = match cmd.mutation {
        McpMutation::MarkQueueItem {
            queue_id,
            action,
            note,
        } => match catalog.mcp_mark_queue_item(queue_id, &action, note, ai_tx) {
            Ok((msg, updated)) => (
                Some(format!("MCP: {}", msg)),
                Ok(serde_json::json!({
                    "ok": true,
                    "message": msg,
                    "queue_item": {
                        "id": updated.id,
                        "verdict": updated.verdict.label(),
                        "risk_score": updated.risk_score,
                        "user_flagged": updated.user_flagged,
                        "user_verified": updated.user_verified,
                        "user_note": updated.user_note,
                        "reversible": updated.has_user_marking(),
                    }
                })),
            ),
            Err(err) => (None, Err(err)),
        },
        McpMutation::MarkEndpointIp { ip, action, note } => {
            match catalog.mcp_mark_endpoint_ip(ip, &action, note) {
                Ok(msg) => (
                    Some(format!("MCP: {}", msg)),
                    Ok(serde_json::json!({
                        "ok": true,
                        "ip": ip,
                        "message": msg,
                    })),
                ),
                Err(err) => (None, Err(err)),
            }
        }
        McpMutation::PromoteStreamEvent { event_id } => {
            match catalog.mcp_promote_stream_event(event_id, ai_tx) {
                Ok(msg) => (
                    Some(format!("MCP: {}", msg)),
                    Ok(serde_json::json!({
                        "ok": true,
                        "event_id": event_id,
                        "message": msg,
                    })),
                ),
                Err(err) => (None, Err(err)),
            }
        }
    };
    let _ = cmd.reply.send(result);
    toast_opt
}

#[allow(clippy::too_many_arguments)]
async fn run_headless(
    seconds: u64,
    headless_chat: Option<String>,
    settings_path: &PathBuf,
    config: &AppConfig,
    catalog: &mut TrafficCatalog,
    capture_rx: &mut mpsc::Receiver<CaptureEvent>,
    ai_channels: &mut AiEngineChannels,
    mcp_handle: &mut McpServerHandle,
    mcp_snapshot: &McpSnapshotHandle,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(seconds.max(1));
    let mut tick_interval = tokio::time::interval(Duration::from_secs(1));

    while Instant::now() < deadline {
        tokio::select! {
            Some(ev) = capture_rx.recv() => {
                catalog.ingest_capture_event(ev, Some(&ai_channels.triage_tx));
            }
            Some(res) = ai_channels.triage_rx.recv() => {
                catalog.apply_ai_result(res);
            }
            Ok(()) = ai_channels.status_rx.changed() => {
                catalog.update_ai_status(ai_channels.status_rx.borrow().clone());
            }
            Ok(()) = mcp_handle.status_rx.changed() => {
                catalog.update_mcp_status(mcp_handle.status_rx.borrow().clone());
            }
            Some(mcp_cmd) = mcp_handle.cmd_rx.recv() => {
                let _ = execute_mcp_catalog_command(catalog, mcp_cmd, Some(&ai_channels.triage_tx));
                mcp::publish_snapshot(mcp_snapshot, Arc::new(catalog.snapshot()));
            }
            _ = tick_interval.tick() => {
                catalog.tick_1s();
                mcp::publish_snapshot(mcp_snapshot, Arc::new(catalog.snapshot()));
            }
            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
    }

    while let Ok(ev) = capture_rx.try_recv() {
        catalog.ingest_capture_event(ev, Some(&ai_channels.triage_tx));
    }
    while let Ok(res) = ai_channels.triage_rx.try_recv() {
        catalog.apply_ai_result(res);
    }
    catalog.update_ai_status(ai_channels.status_rx.borrow().clone());
    catalog.update_mcp_status(mcp_handle.status_rx.borrow().clone());
    mcp::publish_snapshot(mcp_snapshot, Arc::new(catalog.snapshot()));

    let chat_output = if let Some(prompt) = headless_chat {
        let context = catalog.build_chat_telemetry_context(None);
        let snap_arc = Arc::new(catalog.snapshot());
        let req = AiChatRequest {
            request_id: 1,
            prompt: prompt.clone(),
            history: Vec::new(),
            telemetry_context: context,
            attached_item: None,
            snapshot: Some(snap_arc),
        };
        if ai_channels.chat_tx.send(req).await.is_ok() {
            match tokio::time::timeout(Duration::from_secs(60), ai_channels.chat_rx.recv()).await {
                Ok(Some(resp)) => Some(serde_json::json!({
                    "prompt": prompt,
                    "latency_ms": resp.latency_ms,
                    "model_name": resp.model_name,
                    "tools_used": resp.tools_used,
                    "reply": resp.reply.as_ref().ok(),
                    "error": resp.reply.as_ref().err(),
                })),
                _ => Some(serde_json::json!({
                    "prompt": prompt,
                    "error": "Timed out waiting for chat response"
                })),
            }
        } else {
            None
        }
    } else {
        None
    };

    let snap = catalog.snapshot();
    let summary = serde_json::json!({
        "settings_path": settings_path,
        "data_dir": config.data_dir,
        "export_dir": config.export_dir,
        "capture_mode": snap.capture_mode.to_string(),
        "capture_mode_reason": snap.capture_mode_reason,
        "is_admin": snap.is_admin,
        "local_ips": snap.local_ips,
        "interfaces_count": snap.interfaces.len(),
        "ai_status": snap.ai_status,
        "mcp_status": snap.mcp_status,
        "total_packets_in": snap.total_packets_in,
        "total_packets_out": snap.total_packets_out,
        "total_bytes_in": snap.total_bytes_in,
        "total_bytes_out": snap.total_bytes_out,
        "total_errors": snap.total_errors,
        "origins_count": snap.origins.len(),
        "destinations_count": snap.destinations.len(),
        "errors_count": snap.errors.len(),
        "queue_count": snap.queue.len(),
        "verdict_counts": snap.verdict_counts,
        "sample_queue": snap.queue.iter().take(6).map(|q| serde_json::json!({
            "id": q.id,
            "direction": q.direction.to_string(),
            "protocol": q.protocol.to_string(),
            "origin": format!("{}:{}", q.origin_ip, q.origin_port),
            "destination": format!("{}:{}", q.destination_ip, q.destination_port),
            "hostname": q.hostname,
            "process": q.process.as_ref().map(|p| p.name.clone()),
            "verdict": q.verdict.label(),
            "risk_score": q.risk_score,
            "heuristic_score": q.heuristic_score,
            "ai_assessment": q.ai_assessment,
        })).collect::<Vec<_>>(),
        "sample_errors": snap.errors.iter().take(5).map(|e| serde_json::json!({
            "severity": e.severity.to_string(),
            "kind": e.kind.to_string(),
            "detail": e.detail,
        })).collect::<Vec<_>>(),
        "chat_test": chat_output,
    });
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_tui(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    config: &mut AppConfig,
    initial_settings: PortableSettings,
    settings_path: PathBuf,
    base_dir: PathBuf,
    startup_notice: Option<String>,
    catalog: &mut TrafficCatalog,
    capture_handle: &mut CaptureHandle,
    capture_rx: &mut mpsc::Receiver<CaptureEvent>,
    ai_channels: &mut AiEngineChannels,
    mcp_handle: &mut McpServerHandle,
    mcp_snapshot: &McpSnapshotHandle,
) -> Result<()> {
    let mut ui_state = UiState::new();
    ui_state.init_settings(
        initial_settings,
        settings_path.clone(),
        base_dir.clone(),
        capture_handle.is_admin,
    );

    let mut fullscreen = FullscreenController::new();
    if config.start_fullscreen {
        if let Ok(active) = fullscreen.toggle() {
            ui_state.set_fullscreen(active);
            let _ = terminal.clear();
        }
    }
    if let Some(notice) = startup_notice {
        ui_state.set_toast(notice);
    }

    let mut last_tick = Instant::now();
    let mut last_anim_tick = Instant::now();
    let mut last_draw = Instant::now() - Duration::from_millis(200);
    let mut dirty = true;

    let mut snapshot = catalog.snapshot();
    mcp::publish_snapshot(mcp_snapshot, Arc::new(snapshot.clone()));

    loop {
        // 1. Drain capture events (bounded per frame so UI stays snappy)
        let mut drained = 0usize;
        while drained < 256 {
            match capture_rx.try_recv() {
                Ok(ev) => {
                    catalog.ingest_capture_event(ev, Some(&ai_channels.triage_tx));
                    drained += 1;
                    dirty = true;
                }
                Err(_) => break,
            }
        }

        // 2. Drain completed AI triage assessments
        while let Ok(res) = ai_channels.triage_rx.try_recv() {
            catalog.apply_ai_result(res);
            dirty = true;
        }

        // 3. Drain interactive AI chat responses
        while let Ok(chat_resp) = ai_channels.chat_rx.try_recv() {
            ui_state.on_chat_response(chat_resp);
            dirty = true;
        }

        // 4. Check AI & MCP status updates + drain incoming MCP triage commands
        if ai_channels.status_rx.has_changed().unwrap_or(false) {
            let st = ai_channels.status_rx.borrow_and_update().clone();
            catalog.update_ai_status(st);
            dirty = true;
        }
        if mcp_handle.status_rx.has_changed().unwrap_or(false) {
            let st = mcp_handle.status_rx.borrow_and_update().clone();
            catalog.update_mcp_status(st);
            dirty = true;
        }
        while let Ok(mcp_cmd) = mcp_handle.cmd_rx.try_recv() {
            if let Some(toast) =
                execute_mcp_catalog_command(catalog, mcp_cmd, Some(&ai_channels.triage_tx))
            {
                ui_state.set_toast(toast);
            }
            snapshot = catalog.snapshot();
            mcp::publish_snapshot(mcp_snapshot, Arc::new(snapshot.clone()));
            dirty = true;
        }

        // 5. 1-second sparkline tick
        if last_tick.elapsed() >= Duration::from_secs(1) {
            catalog.tick_1s();
            last_tick = Instant::now();
            dirty = true;
        }

        // 6. Smooth UI tick for toast expiry and chat thinking spinner (~3 Hz)
        if last_anim_tick.elapsed() >= Duration::from_millis(330) {
            ui_state.tick();
            last_anim_tick = Instant::now();
            dirty = true;
        }

        // 7. Render at up to ~15-20 FPS when dirty
        if dirty && last_draw.elapsed() >= Duration::from_millis(60) {
            snapshot = catalog.snapshot();
            mcp::publish_snapshot(mcp_snapshot, Arc::new(snapshot.clone()));
            ui_state.sync_threat_alerts(&snapshot);
            terminal.draw(|frame| ui_state.render(frame, &snapshot))?;
            if ui_state.take_pending_alert_beep() && config.alert_sound_on_threat {
                emit_threat_alert_sound();
            }
            last_draw = Instant::now();
            dirty = false;
        }

        // 8. Poll terminal input without blocking the async runtime for long
        if event::poll(Duration::from_millis(35))? {
            let cmd = match event::read()? {
                Event::Key(key) => {
                    dirty = true;
                    ui_state.handle_key(key, &snapshot)
                }
                Event::Mouse(mouse) => {
                    dirty = true;
                    ui_state.handle_mouse(mouse, &snapshot)
                }
                Event::Resize(_, _) => {
                    dirty = true;
                    UiCommand::None
                }
                _ => UiCommand::None,
            };

            match cmd {
                UiCommand::Quit => break,
                UiCommand::ToggleFullscreen => {
                    match fullscreen.toggle() {
                        Ok(active) => {
                            ui_state.set_fullscreen(active);
                            ui_state.set_toast(if active {
                                "Full-screen mode ON (press F11 to restore)"
                            } else {
                                "Full-screen mode OFF"
                            });
                            let _ = terminal.clear();
                        }
                        Err(err) => {
                            ui_state.set_toast(format!("Full-screen toggle failed: {}", err));
                        }
                    }
                    dirty = true;
                }
                UiCommand::Action(action) => {
                    let msg = catalog.handle_user_action(action, Some(&ai_channels.triage_tx));
                    ui_state.set_toast(msg);
                    snapshot = catalog.snapshot();
                    mcp::publish_snapshot(mcp_snapshot, Arc::new(snapshot.clone()));
                    dirty = true;
                }
                UiCommand::SendChat {
                    request_id,
                    prompt,
                    history,
                    focused_summary,
                } => {
                    let fresh_snapshot = catalog.snapshot();
                    let telemetry_context =
                        catalog.build_chat_telemetry_context(focused_summary.as_deref());
                    let req = AiChatRequest {
                        request_id,
                        prompt,
                        history,
                        telemetry_context,
                        attached_item: focused_summary,
                        snapshot: Some(Arc::new(fresh_snapshot)),
                    };
                    if let Err(err) = ai_channels.chat_tx.try_send(req) {
                        ui_state.on_chat_response(AiChatResponse {
                            request_id,
                            reply: Err(format!("Could not queue chat request: {}", err)),
                            latency_ms: 0,
                            model_name: snapshot.ai_status.model_name.clone(),
                            tools_used: Vec::new(),
                        });
                    }
                    dirty = true;
                }
                UiCommand::ApplySettings(mut new_settings) => {
                    new_settings.sanitize();
                    let save_res = save_portable_settings(&new_settings, &settings_path);

                    let mut next_config = config.clone();
                    next_config.apply_portable_settings(&new_settings, &base_dir);
                    let ai_changed = config.ai_settings_changed(&next_config);
                    let cap_changed = config.capture_settings_changed(&next_config);
                    let mcp_changed = config.mcp_settings_changed(&next_config);

                    catalog.apply_config(&next_config);

                    let mut restarted: Vec<&'static str> = Vec::new();
                    if ai_changed {
                        ai_channels.guard.shutdown();
                        *ai_channels = ai::start_ai_engine(next_config.clone());
                        catalog.update_ai_status(ai_channels.status_rx.borrow().clone());
                        restarted.push("AI engine");
                    }
                    if cap_changed {
                        capture_handle.shutdown();
                        let (new_tx, new_rx) = mpsc::channel::<CaptureEvent>(2048);
                        *capture_handle = capture::start_capture(next_config.clone(), new_tx);
                        *capture_rx = new_rx;
                        catalog.set_system_dns_servers(capture_handle.dns_servers.clone());
                        restarted.push("capture");
                    }
                    if mcp_changed {
                        mcp_handle.shutdown();
                        *mcp_handle = mcp::start_mcp_server(&next_config, Arc::clone(mcp_snapshot));
                        catalog.update_mcp_status(mcp_handle.current_status());
                        restarted.push("MCP server");
                    }

                    *config = next_config;
                    ui_state.sync_saved_settings(new_settings);
                    snapshot = catalog.snapshot();
                    mcp::publish_snapshot(mcp_snapshot, Arc::new(snapshot.clone()));

                    let toast = match save_res {
                        Ok(()) => {
                            if restarted.is_empty() {
                                format!("Saved & applied {}", settings_path.display())
                            } else {
                                format!(
                                    "Saved settings & restarted {}",
                                    restarted.join(" + ")
                                )
                            }
                        }
                        Err(err) => {
                            format!("Applied live, but failed saving settings file: {}", err)
                        }
                    };
                    ui_state.set_toast(toast);
                    dirty = true;
                }
                UiCommand::RelaunchAsAdmin(mut draft_settings) => {
                    if capture_handle.is_admin {
                        ui_state.set_toast("Already running with Administrator privileges");
                    } else {
                        draft_settings.sanitize();
                        let _ = save_portable_settings(&draft_settings, &settings_path);
                        match relaunch_as_admin(Some(&settings_path)) {
                            Ok(()) => break,
                            Err(err) => {
                                ui_state.set_toast(err);
                            }
                        }
                    }
                    dirty = true;
                }
                UiCommand::None => {}
            }
        } else {
            tokio::task::yield_now().await;
        }
    }

    fullscreen.restore();
    Ok(())
}

fn emit_threat_alert_sound() {
    use std::io::Write as _;
    let mut stdout = io::stdout();
    let _ = stdout.write_all(b"\x07");
    let _ = stdout.flush();
}
