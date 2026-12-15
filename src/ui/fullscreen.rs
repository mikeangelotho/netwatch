//! Console window full-screen controller (`F11` toggle).
//!
//! On Windows, toggles true full-screen on the active console HWND (`GetConsoleWindow`):
//! 1. **Method A (Primary — Native `conhost` `Alt+Enter`)**: sends `WM_SYSKEYDOWN`
//!    (`VK_RETURN`, `0x201C_0001`) so `conhost.exe` enters its native edge-to-edge
//!    full-screen mode (hiding scrollbars, resizing the screen buffer natively, and
//!    avoiding `WM_GETMINMAXINFO` / `WM_WINDOWPOSCHANGING` offset clamping) and
//!    restores exact original bounds when toggled off.
//! 2. **Method B (Fallback — Borderless + `SW_MAXIMIZE` + `SetWindowPos`)**: if the
//!    terminal does not expand to cover the target monitor after `Alt+Enter` (e.g.,
//!    a third-party terminal emulator), strips `WS_OVERLAPPEDWINDOW`, maximizes, and
//!    positions over `mi.rcMonitor`, saving prior style, bounds, and maximized state
//!    for clean restoration.
//!
//! When no visible console HWND exists (e.g., headless tests, ConPTY pseudo-console,
//! or non-Windows targets), gracefully falls back to software full-screen state.

#[cfg(windows)]
const VK_RETURN: usize = 0x0D;
#[cfg(windows)]
const ALT_ENTER_LPARAM: isize = 0x201C_0001;

#[cfg(windows)]
enum WindowsFullscreenMode {
    None,
    NativeAltEnter {
        hwnd: isize,
    },
    BorderlessMaximized {
        hwnd: isize,
        saved_style: i32,
        saved_rect: windows_sys::Win32::Foundation::RECT,
        was_maximized: bool,
    },
}

/// Returns `true` when `window` covers `monitor` within a small tolerance
/// (`±4px` origin, `-8px` extent) so minor DPI/frame rounding passes while
/// offset or clamped console windows are rejected.
#[cfg(any(windows, test))]
fn rect_covers_monitor(window: (i32, i32, i32, i32), monitor: (i32, i32, i32, i32)) -> bool {
    let (wl, wt, wr, wb) = window;
    let (ml, mt, mr, mb) = monitor;
    let mon_w = mr.saturating_sub(ml);
    let mon_h = mb.saturating_sub(mt);
    if mon_w <= 0 || mon_h <= 0 {
        return false;
    }
    let win_w = wr.saturating_sub(wl);
    let win_h = wb.saturating_sub(wt);
    wl.saturating_sub(ml).saturating_abs() <= 4
        && wt.saturating_sub(mt).saturating_abs() <= 4
        && win_w >= mon_w.saturating_sub(8)
        && win_h >= mon_h.saturating_sub(8)
}

/// Manages full-screen toggle & clean restoration for the console window.
pub struct FullscreenController {
    active: bool,
    #[cfg(windows)]
    software_only: bool,
    #[cfg(windows)]
    win_mode: WindowsFullscreenMode,
}

impl Default for FullscreenController {
    fn default() -> Self {
        Self::new()
    }
}

impl FullscreenController {
    /// Create a new controller starting in normal (windowed) mode.
    pub fn new() -> Self {
        Self {
            active: false,
            #[cfg(windows)]
            software_only: false,
            #[cfg(windows)]
            win_mode: WindowsFullscreenMode::None,
        }
    }

    /// Create a software-only controller for deterministic unit testing without mutating host windows.
    #[cfg(all(test, windows))]
    fn new_software_only() -> Self {
        Self {
            active: false,
            software_only: true,
            win_mode: WindowsFullscreenMode::None,
        }
    }

    /// Returns `true` when full-screen mode is currently active.
    pub fn is_fullscreen(&self) -> bool {
        self.active
    }

    /// Toggle full-screen mode on or off, returning the new active state.
    pub fn toggle(&mut self) -> Result<bool, String> {
        if self.active {
            self.restore();
            return Ok(false);
        }

        #[cfg(windows)]
        {
            if !self.software_only {
                self.enter_windows_fullscreen();
            }
            self.active = true;
            Ok(true)
        }

        #[cfg(not(windows))]
        {
            self.active = true;
            Ok(true)
        }
    }

    /// Restore normal window style and geometry if currently in full-screen mode.
    pub fn restore(&mut self) {
        if !self.active {
            return;
        }

        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::HWND;
            use windows_sys::Win32::UI::WindowsAndMessaging::{
                SendMessageW, SetWindowLongW, SetWindowPos, ShowWindow, GWL_STYLE, HWND_TOP,
                SWP_FRAMECHANGED, SWP_NOOWNERZORDER, SW_MAXIMIZE, SW_RESTORE, WM_SYSKEYDOWN,
            };

            match std::mem::replace(&mut self.win_mode, WindowsFullscreenMode::None) {
                WindowsFullscreenMode::NativeAltEnter { hwnd } => {
                    let hwnd = hwnd as HWND;
                    // SAFETY: `hwnd` was obtained from `GetConsoleWindow()` and verified
                    // non-null and visible when entering native `conhost` full-screen.
                    unsafe {
                        SendMessageW(hwnd, WM_SYSKEYDOWN, VK_RETURN, ALT_ENTER_LPARAM);
                    }
                }
                WindowsFullscreenMode::BorderlessMaximized {
                    hwnd,
                    saved_style,
                    saved_rect,
                    was_maximized,
                } => {
                    let hwnd = hwnd as HWND;
                    let width = saved_rect.right.saturating_sub(saved_rect.left);
                    let height = saved_rect.bottom.saturating_sub(saved_rect.top);
                    // SAFETY: `hwnd` was obtained from `GetConsoleWindow()` and verified
                    // non-null and visible when entering full-screen; `saved_style` and
                    // `saved_rect` were captured from its restored normal window state.
                    unsafe {
                        ShowWindow(hwnd, SW_RESTORE);
                        SetWindowLongW(hwnd, GWL_STYLE, saved_style);
                        SetWindowPos(
                            hwnd,
                            HWND_TOP,
                            saved_rect.left,
                            saved_rect.top,
                            width,
                            height,
                            SWP_NOOWNERZORDER | SWP_FRAMECHANGED,
                        );
                        if was_maximized {
                            ShowWindow(hwnd, SW_MAXIMIZE);
                        }
                    }
                }
                WindowsFullscreenMode::None => {}
            }
        }

        self.active = false;
    }

    #[cfg(windows)]
    fn enter_windows_fullscreen(&mut self) {
        use std::mem::size_of;
        use windows_sys::Win32::Foundation::RECT;
        use windows_sys::Win32::Graphics::Gdi::{
            GetMonitorInfoW, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTONEAREST,
            MONITOR_DEFAULTTOPRIMARY,
        };
        use windows_sys::Win32::System::Console::GetConsoleWindow;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetWindowLongW, GetWindowRect, IsWindowVisible, SendMessageW, SetWindowLongW,
            SetWindowPos, ShowWindow, GWL_STYLE, HWND_TOP, SWP_FRAMECHANGED, SWP_NOOWNERZORDER,
            SWP_SHOWWINDOW, SW_MAXIMIZE, SW_RESTORE, WM_SYSKEYDOWN, WS_MAXIMIZE, WS_MINIMIZE,
            WS_OVERLAPPEDWINDOW,
        };

        // SAFETY: Standard Win32 console and windowing calls guarded by null & validity checks.
        unsafe {
            let hwnd = GetConsoleWindow();
            if hwnd.is_null() || IsWindowVisible(hwnd) == 0 {
                // Headless test, pseudo-terminal (ConPTY), or hidden console: software fullscreen.
                return;
            }

            let mut monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
            if monitor.is_null() {
                monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTOPRIMARY);
            }
            if monitor.is_null() {
                return;
            }

            let mut mi = MONITORINFO {
                cbSize: size_of::<MONITORINFO>() as u32,
                rcMonitor: RECT {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                },
                rcWork: RECT {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                },
                dwFlags: 0,
            };
            if GetMonitorInfoW(monitor, &mut mi) == 0 {
                return;
            }

            let rc = mi.rcMonitor;
            let mon_w = rc.right.saturating_sub(rc.left);
            let mon_h = rc.bottom.saturating_sub(rc.top);
            if mon_w <= 0 || mon_h <= 0 {
                return;
            }

            // Method A (Primary): Trigger native `conhost.exe` Alt+Enter full-screen toggle.
            SendMessageW(hwnd, WM_SYSKEYDOWN, VK_RETURN, ALT_ENTER_LPARAM);

            // Give DWM/conhost up to ~160ms to complete its asynchronous window resize before
            // deciding whether to fall back to Method B.
            let mut after_rect = RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            let mut covered = false;
            for attempt in 0..8 {
                if GetWindowRect(hwnd, &mut after_rect) != 0
                    && rect_covers_monitor(
                        (
                            after_rect.left,
                            after_rect.top,
                            after_rect.right,
                            after_rect.bottom,
                        ),
                        (rc.left, rc.top, rc.right, rc.bottom),
                    )
                {
                    covered = true;
                    break;
                }
                if attempt < 7 {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
            }
            if covered {
                self.win_mode = WindowsFullscreenMode::NativeAltEnter {
                    hwnd: hwnd as isize,
                };
                return;
            }

            // Method B (Fallback): Strip window chrome, maximize, and position over the monitor.
            let initial_style = GetWindowLongW(hwnd, GWL_STYLE);
            let was_maximized = ((initial_style as u32) & WS_MAXIMIZE) != 0;
            if ((initial_style as u32) & (WS_MAXIMIZE | WS_MINIMIZE)) != 0 {
                ShowWindow(hwnd, SW_RESTORE);
            }

            let saved_style = GetWindowLongW(hwnd, GWL_STYLE);
            let mut saved_rect = RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            if GetWindowRect(hwnd, &mut saved_rect) == 0 {
                return;
            }

            let borderless_style = saved_style & !(WS_OVERLAPPEDWINDOW as i32);
            SetWindowLongW(hwnd, GWL_STYLE, borderless_style);
            ShowWindow(hwnd, SW_MAXIMIZE);
            SetWindowPos(
                hwnd,
                HWND_TOP,
                rc.left,
                rc.top,
                mon_w,
                mon_h,
                SWP_NOOWNERZORDER | SWP_FRAMECHANGED | SWP_SHOWWINDOW,
            );

            self.win_mode = WindowsFullscreenMode::BorderlessMaximized {
                hwnd: hwnd as isize,
                saved_style,
                saved_rect,
                was_maximized,
            };
        }
    }
}

impl Drop for FullscreenController {
    fn drop(&mut self) {
        self.restore();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_starts_windowed_and_restore_is_idempotent() {
        let mut ctrl = FullscreenController::default();
        assert!(!ctrl.is_fullscreen());
        ctrl.restore();
        assert!(!ctrl.is_fullscreen());
    }

    #[test]
    fn toggle_and_restore_cycle_cleanly() {
        #[cfg(windows)]
        let mut ctrl = FullscreenController::new_software_only();
        #[cfg(not(windows))]
        let mut ctrl = FullscreenController::new();

        assert!(!ctrl.is_fullscreen());
        assert_eq!(ctrl.toggle(), Ok(true));
        assert!(ctrl.is_fullscreen());

        assert_eq!(ctrl.toggle(), Ok(false));
        assert!(!ctrl.is_fullscreen());

        // Enter again and verify explicit restore resets state cleanly.
        assert_eq!(ctrl.toggle(), Ok(true));
        assert!(ctrl.is_fullscreen());
        ctrl.restore();
        assert!(!ctrl.is_fullscreen());
    }

    #[test]
    fn rect_covers_monitor_accepts_exact_and_tolerant_bounds_and_rejects_offset_or_clamped() {
        let primary = (0, 0, 1920, 1080);

        // Exact edge-to-edge coverage.
        assert!(rect_covers_monitor((0, 0, 1920, 1080), primary));

        // Within +/-4px origin and -8px size tolerance.
        assert!(rect_covers_monitor((4, -4, 1916, 1068), primary));
        assert!(rect_covers_monitor((-2, 2, 1922, 1082), primary));

        // Multi-monitor negative/offset monitor coordinates.
        let left_monitor = (-1920, 0, 0, 1080);
        assert!(rect_covers_monitor((-1920, 0, 0, 1080), left_monitor));
        assert!(!rect_covers_monitor((0, 0, 1920, 1080), left_monitor));

        // Offset conhost window bug (shifted right/down even if large enough).
        assert!(!rect_covers_monitor((156, 156, 2076, 1236), primary));
        assert!(!rect_covers_monitor((156, 156, 1389, 995), primary));

        // Origin aligned but clamped smaller than monitor.
        assert!(!rect_covers_monitor((0, 0, 1233, 839), primary));
        assert!(!rect_covers_monitor((0, 0, 1911, 1080), primary));
        assert!(!rect_covers_monitor((0, 0, 1920, 1071), primary));

        // Origin just outside 4px tolerance.
        assert!(!rect_covers_monitor((5, 0, 1925, 1080), primary));
        assert!(!rect_covers_monitor((0, 5, 1920, 1085), primary));

        // Degenerate zero/negative monitor rect.
        assert!(!rect_covers_monitor((0, 0, 1920, 1080), (0, 0, 0, 0)));
        assert!(!rect_covers_monitor((0, 0, 1920, 1080), (100, 100, 50, 50)));
    }
}
