//! Настройки запуска вне GUI: режим графики (обычный или простой).
//!
//! Файл `%LOCALAPPDATA%\Просто Подпись\renderer.txt`:
//!   `simple` — простая (программная) версия, работает без видеокарты;
//!   `normal` или файла нет — обычная версия на OpenGL/DirectX.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

static SIMPLE_ACTIVE: AtomicBool = AtomicBool::new(false);

fn base_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("Просто Подпись")
}

fn pref_path() -> PathBuf {
    base_dir().join("renderer.txt")
}

/// Сохранённый пользователем режим: true — простая версия.
pub fn simple_saved() -> bool {
    std::fs::read_to_string(pref_path())
        .map(|text| text.trim() == "simple")
        .unwrap_or(false)
}

/// Сохраняет выбранный режим.
pub fn set_simple_saved(value: bool) {
    let path = pref_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(&path, if value { "simple" } else { "normal" });
}

/// Запущен ли сейчас процесс простой версии.
pub fn simple_active() -> bool {
    SIMPLE_ACTIVE.load(Ordering::Relaxed)
}

pub fn set_simple_active(value: bool) {
    SIMPLE_ACTIVE.store(value, Ordering::Relaxed);
}

/// Пути к обычному и простому exe. Простой лежит в подпапке `simple`.
pub fn exe_paths() -> (PathBuf, PathBuf) {
    let current = std::env::current_exe().unwrap_or_default();
    let dir = current.parent().map(PathBuf::from).unwrap_or_default();
    if dir
        .file_name()
        .map(|name| name == "simple")
        .unwrap_or(false)
    {
        let app = dir.parent().map(PathBuf::from).unwrap_or_default();
        (
            app.join("Podpis.exe"),
            dir.join("Podpis-Simple.exe"),
        )
    } else {
        (
            dir.join("Podpis.exe"),
            dir.join("simple").join("Podpis-Simple.exe"),
        )
    }
}

/// Установлена ли простая версия (exe и библиотеки Mesa рядом с ним).
pub fn simple_available() -> bool {
    let (_, simple) = exe_paths();
    simple.is_file()
        && simple
            .parent()
            .map(|dir| {
                dir.join("opengl32.dll").is_file() && dir.join("libgallium_wgl.dll").is_file()
            })
            .unwrap_or(false)
}

/// Запускает отдельный экземпляр приложения, передавая ему открытые файлы.
pub fn launch(exe: &Path, paths: &[PathBuf]) -> Result<(), String> {
    let mut command = std::process::Command::new(exe);
    command.args(paths);
    command
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("{}: {}", exe.display(), e))
}
