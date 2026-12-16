#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod icons;
mod report;
mod theme;
mod win;

use app::CryptoLineApp;
use eframe::egui;
use std::path::PathBuf;

/// Иконка окна: RGBA 256×256, подготовлена из assets/app_icon.png.
pub(crate) const ICON_RGBA: &[u8] = include_bytes!("../assets/app_icon_256.rgba");
pub(crate) const ICON_SIZE: u32 = 256;
/// Логотип для сайдбара: обрезанный по содержимому, RGBA 192×244.
pub(crate) const LOGO_RGBA: &[u8] = include_bytes!("../assets/app_logo.rgba");
pub(crate) const LOGO_W: u32 = 192;
pub(crate) const LOGO_H: u32 = 244;
/// Маска росчерка для анимации заставки: белая, RGBA 420×265.
pub(crate) const SIG_RGBA: &[u8] = include_bytes!("../assets/app_sig.rgba");
pub(crate) const SIG_W: u32 = 420;
pub(crate) const SIG_H: u32 = 265;

fn native_options(renderer: eframe::Renderer) -> eframe::NativeOptions {
    eframe::NativeOptions {
        renderer,
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1360.0, 860.0])
            .with_min_inner_size([1120.0, 700.0])
            .with_title("Просто Подпись")
            .with_decorations(false)
            .with_resizable(true)
            .with_icon(egui::IconData {
                rgba: ICON_RGBA.to_vec(),
                width: ICON_SIZE,
                height: ICON_SIZE,
            }),
        ..Default::default()
    }
}

fn run(paths: Vec<PathBuf>, renderer: eframe::Renderer) -> Result<(), String> {
    eframe::run_native(
        "prosto-podpis",
        native_options(renderer),
        Box::new(move |cc| {
            theme::ensure(&cc.egui_ctx);
            Box::new(CryptoLineApp::with_paths(paths))
        }),
    )
    .map_err(|e| e.to_string())
}

fn log_startup_error(text: &str) {
    use std::io::Write;
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join("Просто Подпись");
    let _ = std::fs::create_dir_all(&dir);
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("startup.log"))
    {
        let _ = writeln!(file, "{}", text);
    }
}

/// Показывает окно с ошибкой запуска (в release у процесса нет консоли).
fn show_startup_error(text: &str) {
    #[cfg(windows)]
    {
        #[link(name = "user32")]
        extern "system" {
            fn MessageBoxW(hwnd: usize, text: *const u16, caption: *const u16, utype: u32) -> i32;
        }
        let body: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let title: Vec<u16> = "Просто Подпись"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            MessageBoxW(0, body.as_ptr(), title.as_ptr(), 0x10);
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!("{}", text);
    }
}

fn main() {
    // Тема из настроек — до создания окна.
    theme::set_light(theme::load_saved());

    let paths: Vec<PathBuf> = std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with('-'))
        .map(PathBuf::from)
        .collect();

    // Сначала OpenGL (glow), при недоступности — wgpu (DirectX 12 / WARP).
    let errors = match run(paths.clone(), eframe::Renderer::Glow) {
        Ok(()) => return,
        Err(e) => format!("OpenGL: {}", e),
    };
    log_startup_error(&errors);
    match run(paths, eframe::Renderer::Wgpu) {
        Ok(()) => return,
        Err(e) => {
            let text = format!(
                "Не удалось запустить графический интерфейс.\n\n{}\nDirectX: {}\n\nЛог: %LOCALAPPDATA%\\Просто Подпись\\startup.log",
                errors, e
            );
            log_startup_error(&format!("wgpu: {}", e));
            show_startup_error(&text);
        }
    }
}
