#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod etrust;
mod icons;
mod report;
mod settings;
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

const RELEASES_LATEST: &str =
    "https://github.com/cherneyivan-cloud/prosto-podpis/releases/latest/download/ProstoPodpis-Setup.exe";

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
    // Отладочный выключатель рендерера: позволяет проверить сценарий
    // «нет видеокарты» на обычном компьютере.
    if !settings::simple_active()
        && std::env::var_os("PROSTO_PODPIS_FORCE_GRAPHICS_ERROR").is_some()
    {
        return Err(match renderer {
            eframe::Renderer::Glow => {
                "glutin error: extension to create ES context with wgl is not present".to_string()
            }
            _ => "WGPU error: Failed to create wgpu adapter, no suitable adapter found.".to_string(),
        });
    }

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

#[cfg(windows)]
fn message_box(text: &str, flags: u32) -> i32 {
    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(hwnd: usize, text: *const u16, caption: *const u16, utype: u32) -> i32;
    }
    let body: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let title: Vec<u16> = "Просто Подпись"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe { MessageBoxW(0, body.as_ptr(), title.as_ptr(), flags) }
}

#[cfg(not(windows))]
fn message_box(text: &str, _flags: u32) -> i32 {
    eprintln!("{}", text);
    0
}

/// Показывает окно с ошибкой запуска (в release у процесса нет консоли).
fn show_startup_error(text: &str) {
    message_box(text, 0x0000_0010);
}

/// Вопрос «Да/Нет»; true — пользователь выбрал «Да».
fn ask_question(text: &str) -> bool {
    message_box(text, 0x0000_0004 | 0x0000_0020) == 6
}

/// Простая версия использует программный OpenGL (Mesa llvmpipe).
fn enable_software_gl() {
    std::env::set_var("GALLIUM_DRIVER", "llvmpipe");
    std::env::set_var("LIBGL_ALWAYS_SOFTWARE", "1");
}

fn delegate(target: &std::path::Path, paths: &[PathBuf], what: &str) -> bool {
    if !target.is_file() {
        show_startup_error(&format!(
            "{} не найдена рядом с программой.\n\nПереустановите «Просто Подпись».\n{}",
            what, RELEASES_LATEST
        ));
        return false;
    }
    if let Err(e) = settings::launch(target, paths) {
        show_startup_error(&format!("Не удалось запустить {}: {}", what, e));
        return false;
    }
    true
}

fn main() {
    // Тема из настроек — до создания окна.
    theme::set_light(theme::load_saved());

    let args: Vec<String> = std::env::args().collect();
    let force_simple = args.iter().any(|a| a == "--simple");
    let force_normal = args.iter().any(|a| a == "--normal");
    let paths: Vec<PathBuf> = args
        .iter()
        .skip(1)
        .filter(|a| !a.starts_with('-'))
        .map(PathBuf::from)
        .collect();

    let (normal_exe, simple_exe) = settings::exe_paths();
    let current = std::env::current_exe().unwrap_or_default();
    let current_dir = current.parent().map(PathBuf::from).unwrap_or_default();
    let exe_name = current
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let mesa_next = current_dir.join("opengl32.dll").is_file();
    // Это процесс простой версии? (Podpis-Simple.exe рядом с Mesa DLL)
    let running_simple = exe_name.contains("simple") || mesa_next;

    if running_simple {
        if force_normal && normal_exe != current {
            if delegate(&normal_exe, &paths, "Обычная версия") {
                return;
            }
        }
        if !mesa_next {
            show_startup_error(
                "Не найдены библиотеки простой версии (opengl32.dll, libgallium_wgl.dll).\n\nПереустановите «Просто Подпись».",
            );
            return;
        }
        settings::set_simple_active(true);
        // Запуск простой версии означает выбор простого режима по умолчанию.
        settings::set_simple_saved(true);
        enable_software_gl();

        let error = match run(paths.clone(), eframe::Renderer::Glow) {
            Ok(()) => return,
            Err(e) => e,
        };
        log_startup_error(&format!("simple (Mesa llvmpipe): {}", error));
        let text = format!(
            "Не удалось запустить простую версию (программный рендеринг).\n\n{}\n\nПереключиться на обычную версию?",
            error
        );
        if ask_question(&text) {
            settings::set_simple_saved(false);
            if normal_exe != current {
                delegate(&normal_exe, &paths, "Обычная версия");
            }
        }
        return;
    }

    if force_simple {
        // Ярлык «без видеокарты» передаёт --simple обычному exe.
        delegate(&simple_exe, &paths, "Простая версия");
        return;
    }

    // Пользователь уже переключился на простую версию — запускаем её.
    if !force_normal && settings::simple_saved() && settings::simple_available() {
        if settings::launch(&simple_exe, &paths).is_ok() {
            return;
        }
    }

    // Сначала OpenGL (glow), при недоступности — wgpu (DirectX 12 / WARP).
    let errors = match run(paths.clone(), eframe::Renderer::Glow) {
        Ok(()) => return,
        Err(e) => format!("OpenGL: {}", e),
    };
    log_startup_error(&errors);
    let wgpu_error = match run(paths.clone(), eframe::Renderer::Wgpu) {
        Ok(()) => return,
        Err(e) => e,
    };
    log_startup_error(&format!("wgpu: {}", wgpu_error));

    if settings::simple_available() {
        let text = format!(
            "Не удалось запустить графический интерфейс.\n\n{}\nDirectX: {}\n\nЗапустить простую версию? Она рисует интерфейс на процессоре и работает без видеокарты.",
            errors, wgpu_error
        );
        if ask_question(&text) {
            settings::set_simple_saved(true);
            if !delegate(&simple_exe, &paths, "Простая версия") {
                settings::set_simple_saved(false);
            }
        }
    } else {
        let text = format!(
            "Не удалось запустить графический интерфейс.\n\n{}\nDirectX: {}\n\nПростая версия не установлена. Переустановите программу:\n{}\n\nЛог: %LOCALAPPDATA%\\Просто Подпись\\startup.log",
            errors, wgpu_error, RELEASES_LATEST
        );
        show_startup_error(&text);
    }
}
