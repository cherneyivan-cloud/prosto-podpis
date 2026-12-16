//! Визуальная тема приложения: две палитры (тёмная Dark Slate и светлая),
//! типографика, тени.
//!
//! Цвета берутся функциями (`bg_window()`, `accent()`, …): они читают
//! текущую палитру, поэтому тема переключается на лету.

use eframe::egui::{
    self, Color32, FontData, FontFamily, FontId, Rounding, Stroke, TextStyle, Vec2,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub mod animation;
pub use animation::{
    animate_bool, animate_value, dur, ease_in_out_cubic, ease_out_cubic, lerp_color,
    reduced_motion, set_reduced_motion, with_alpha, FAST, NORMAL, PANEL,
};

// --- Палитра ---------------------------------------------------------------

#[derive(Clone, Copy)]
pub struct Palette {
    pub bg_window: Color32,
    pub bg_titlebar: Color32,
    pub bg_workspace: Color32,
    pub bg_card: Color32,
    pub bg_card_hover: Color32,
    pub bg_sunken: Color32,
    pub bg_panel: Color32,
    pub bg_chip: Color32,
    pub bg_row_hover: Color32,
    pub bg_active_row: Color32,
    pub bg_sidebar_dark: Color32,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub accent_soft: Color32,
    pub text: Color32,
    pub text_soft: Color32,
    pub text_muted: Color32,
    pub text_dim: Color32,
    pub divider: Color32,
    pub divider_soft: Color32,
    pub green: Color32,
    pub amber: Color32,
    pub red: Color32,
    pub teal: Color32,
    pub purple: Color32,
    pub pdf_red: Color32,
    pub zip_yellow: Color32,
    pub status_queued: Color32,
    pub status_signed: Color32,
}

const fn rgb(hex: u32) -> Color32 {
    Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

pub static DARK: Palette = Palette {
    bg_window: rgb(0x232530),
    bg_titlebar: rgb(0x2A2C39),
    bg_workspace: rgb(0x2B2D3A),
    bg_card: rgb(0x353849),
    bg_card_hover: rgb(0x3B3E51),
    bg_sunken: rgb(0x2F3140),
    bg_panel: rgb(0x303341),
    bg_chip: rgb(0x2E3142),
    bg_row_hover: rgb(0x303342),
    bg_active_row: rgb(0x2A2C38),
    bg_sidebar_dark: rgb(0x1B1D28),
    accent: rgb(0x4B6BFB),
    accent_hover: rgb(0x5F7DFF),
    accent_soft: rgb(0x333C66),
    text: rgb(0xFFFFFF),
    text_soft: rgb(0xC6CAD8),
    text_muted: rgb(0x8E92A4),
    text_dim: rgb(0x6B6F82),
    divider: rgb(0x3A3D4D),
    divider_soft: rgb(0x323544),
    green: rgb(0x3DD68C),
    amber: rgb(0xF2B84B),
    red: rgb(0xE85D5D),
    teal: rgb(0x3EA9C9),
    purple: rgb(0x7A5AF8),
    pdf_red: rgb(0xE04F5F),
    zip_yellow: rgb(0xE3BE4E),
    status_queued: rgb(0x2DD4BF),
    status_signed: rgb(0x10B981),
};

pub static LIGHT: Palette = Palette {
    bg_window: rgb(0xEEF1F7),
    bg_titlebar: rgb(0xE3E8F1),
    bg_workspace: rgb(0xF7F9FC),
    bg_card: rgb(0xFFFFFF),
    bg_card_hover: rgb(0xE9EEF8),
    bg_sunken: rgb(0xE7ECF5),
    bg_panel: rgb(0xFFFFFF),
    bg_chip: rgb(0xEDF1F9),
    bg_row_hover: rgb(0xEEF2FA),
    bg_active_row: rgb(0xE3E9F5),
    bg_sidebar_dark: rgb(0xE8ECF4),
    accent: rgb(0x4B6BFB),
    accent_hover: rgb(0x3D5CF0),
    accent_soft: rgb(0xDCE4FF),
    text: rgb(0x1A1E2A),
    text_soft: rgb(0x343B4D),
    text_muted: rgb(0x5F6678),
    text_dim: rgb(0x8A90A2),
    divider: rgb(0xD5DBE7),
    divider_soft: rgb(0xE2E7F0),
    green: rgb(0x12A877),
    amber: rgb(0xC98816),
    red: rgb(0xD64545),
    teal: rgb(0x1F97AD),
    purple: rgb(0x6046DC),
    pdf_red: rgb(0xD94858),
    zip_yellow: rgb(0xC79A18),
    status_queued: rgb(0x1AAE9C),
    status_signed: rgb(0x0FA06F),
};

static LIGHT_MODE: AtomicBool = AtomicBool::new(false);

pub fn set_light(value: bool) {
    LIGHT_MODE.store(value, Ordering::Relaxed);
}

pub fn is_light() -> bool {
    LIGHT_MODE.load(Ordering::Relaxed)
}

pub fn palette() -> &'static Palette {
    if is_light() {
        &LIGHT
    } else {
        &DARK
    }
}

/// Файл настроек темы: `%LOCALAPPDATA%\Просто Подпись\settings.txt`.
fn settings_path() -> std::path::PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("Просто Подпись").join("settings.txt")
}

/// Читает сохранённую тему (по умолчанию — тёмная).
pub fn load_saved() -> bool {
    std::fs::read_to_string(settings_path())
        .map(|text| text.trim() == "light")
        .unwrap_or(false)
}

/// Сохраняет выбранную тему.
pub fn save(light: bool) {
    let path = settings_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(&path, if light { "light" } else { "dark" });
}

pub fn toggle_off() -> Color32 {
    if is_light() {
        rgb(0xC3C9D8)
    } else {
        rgb(0x4A4E5F)
    }
}

macro_rules! color_fns {
    ($($name:ident => $field:ident),* $(,)?) => {
        $(
            pub fn $name() -> Color32 {
                palette().$field
            }
        )*
    };
}

color_fns!(
    bg_window => bg_window,
    bg_titlebar => bg_titlebar,
    bg_workspace => bg_workspace,
    bg_card => bg_card,
    bg_card_hover => bg_card_hover,
    bg_sunken => bg_sunken,
    bg_panel => bg_panel,
    bg_chip => bg_chip,
    bg_row_hover => bg_row_hover,
    bg_active_row => bg_active_row,
    bg_sidebar_dark => bg_sidebar_dark,
    accent => accent,
    accent_hover => accent_hover,
    accent_soft => accent_soft,
    text => text,
    text_soft => text_soft,
    text_muted => text_muted,
    text_dim => text_dim,
    divider => divider,
    divider_soft => divider_soft,
    green => green,
    amber => amber,
    red => red,
    teal => teal,
    purple => purple,
    pdf_red => pdf_red,
    zip_yellow => zip_yellow,
    status_queued => status_queued,
    status_signed => status_signed,
);

// --- Типографика -----------------------------------------------------------

const MEDIUM_FAMILY: &str = "ui-medium";

pub fn medium_family() -> FontFamily {
    FontFamily::Name(Arc::from(MEDIUM_FAMILY))
}

/// Полужирное начертание (Roboto Medium / Segoe UI Bold) для заголовков.
pub fn medium(size: f32) -> FontId {
    FontId::new(size, medium_family())
}

/// Обычное начертание (Roboto / Segoe UI) для основного текста.
pub fn regular(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

pub fn mono(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}

// --- Тени ------------------------------------------------------------------

/// Тень карточки — тёплая и мягкая: приподнимает её.
pub fn card_shadow() -> egui::epaint::Shadow {
    egui::epaint::Shadow {
        offset: Vec2::new(0.0, 10.0),
        blur: 28.0,
        spread: 0.0,
        color: Color32::from_black_alpha(if is_light() { 34 } else { 70 }),
    }
}

/// Мягкая тень для плавающих панелей и всплывающих окон.
pub fn soft_shadow() -> egui::epaint::Shadow {
    egui::epaint::Shadow {
        offset: Vec2::new(0.0, 6.0),
        blur: 18.0,
        spread: 0.0,
        color: Color32::from_black_alpha(if is_light() { 26 } else { 45 }),
    }
}

/// Глубокая тень для плавающего оркестратора подписей.
pub fn floating_shadow() -> egui::epaint::Shadow {
    egui::epaint::Shadow {
        offset: Vec2::new(0.0, 22.0),
        blur: 60.0,
        spread: 0.0,
        color: Color32::from_black_alpha(if is_light() { 60 } else { 130 }),
    }
}

// --- Стили egui ------------------------------------------------------------

/// Один раз задаёт шрифты; визуальные стили — по текущей палитре.
pub fn ensure(ctx: &egui::Context) {
    let id = egui::Id::new("cryptoline_theme_ready");
    if ctx.data(|d| d.get_temp::<bool>(id).unwrap_or(false)) {
        return;
    }
    ctx.data_mut(|d| d.insert_temp(id, true));
    install_fonts(ctx);
    apply(ctx);
}

/// Переустанавливает визуальные стили под текущую палитру (после смены темы).
pub fn apply(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();

    style.text_styles = [
        (TextStyle::Heading, medium(22.0)),
        (TextStyle::Body, regular(14.0)),
        (TextStyle::Monospace, mono(12.0)),
        (TextStyle::Button, regular(14.0)),
        (TextStyle::Small, regular(12.0)),
    ]
    .into();

    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.spacing.button_padding = Vec2::new(12.0, 8.0);
    style.spacing.interact_size = Vec2::new(32.0, 32.0);
    style.spacing.scroll.bar_width = 7.0;
    style.spacing.scroll.bar_inner_margin = 4.0;
    style.spacing.scroll.floating = true;

    let light = is_light();
    let mut v = if light {
        egui::Visuals::light()
    } else {
        egui::Visuals::dark()
    };
    v.dark_mode = !light;
    v.panel_fill = bg_window();
    v.window_fill = bg_panel();
    v.extreme_bg_color = bg_sunken();
    v.faint_bg_color = bg_card_hover();
    v.code_bg_color = bg_sunken();
    v.window_stroke = Stroke::new(1.0_f32, divider());
    v.window_rounding = Rounding::same(14.0);
    v.menu_rounding = Rounding::same(10.0);
    v.window_shadow = card_shadow();
    v.popup_shadow = soft_shadow();
    v.selection.bg_fill = if light {
        Color32::from_rgb(0xCC, 0xD6, 0xFF)
    } else {
        Color32::from_rgb(0x3A, 0x4C, 0xA8)
    };
    v.selection.stroke = Stroke::new(1.0_f32, accent());
    v.hyperlink_color = accent();
    v.warn_fg_color = amber();
    v.error_fg_color = red();
    v.override_text_color = None;

    v.widgets.noninteractive.bg_fill = bg_card();
    v.widgets.noninteractive.weak_bg_fill = bg_card();
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, divider_soft());
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, text());
    v.widgets.noninteractive.rounding = Rounding::same(10.0);

    v.widgets.inactive.bg_fill = bg_sunken();
    v.widgets.inactive.weak_bg_fill = bg_sunken();
    v.widgets.inactive.bg_stroke = Stroke::NONE;
    v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, text_soft());
    v.widgets.inactive.rounding = Rounding::same(10.0);
    v.widgets.inactive.expansion = 0.0;

    v.widgets.hovered.bg_fill = bg_card_hover();
    v.widgets.hovered.weak_bg_fill = bg_card_hover();
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, divider());
    v.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, text());
    v.widgets.hovered.rounding = Rounding::same(10.0);
    v.widgets.hovered.expansion = 0.0;

    v.widgets.active.bg_fill = accent();
    v.widgets.active.weak_bg_fill = accent();
    v.widgets.active.bg_stroke = Stroke::NONE;
    v.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    v.widgets.active.rounding = Rounding::same(10.0);
    v.widgets.active.expansion = 0.0;

    v.widgets.open.bg_fill = bg_card_hover();
    v.widgets.open.weak_bg_fill = bg_card_hover();
    v.widgets.open.bg_stroke = Stroke::new(1.0_f32, divider());
    v.widgets.open.fg_stroke = Stroke::new(1.0_f32, text());
    v.widgets.open.rounding = Rounding::same(10.0);

    style.visuals = v;
    ctx.set_style(style);
}

fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();

    // Inter, если установлен, иначе Roboto (предпочтительно), затем Segoe UI.
    let regular_candidates = [
        r"C:\Windows\Fonts\Inter-Regular.ttf",
        r"C:\Windows\Fonts\Inter.ttf",
        r"C:\Windows\Fonts\Roboto-Regular.ttf",
        r"C:\Windows\Fonts\segoeui.ttf",
    ];
    let medium_candidates = [
        r"C:\Windows\Fonts\Inter-SemiBold.ttf",
        r"C:\Windows\Fonts\Inter-Medium.ttf",
        r"C:\Windows\Fonts\Roboto-Medium.ttf",
        r"C:\Windows\Fonts\seguisb.ttf",
        r"C:\Windows\Fonts\segoeuib.ttf",
    ];

    if let Some(bytes) = regular_candidates
        .iter()
        .find_map(|p| std::fs::read(p).ok())
    {
        fonts
            .font_data
            .insert("ui".to_owned(), FontData::from_owned(bytes));
        if let Some(list) = fonts.families.get_mut(&FontFamily::Proportional) {
            list.insert(0, "ui".to_owned());
        }
    }

    let mut medium_list: Vec<String> = Vec::new();
    if let Some(bytes) = medium_candidates
        .iter()
        .find_map(|p| std::fs::read(p).ok())
    {
        fonts
            .font_data
            .insert(MEDIUM_FAMILY.to_owned(), FontData::from_owned(bytes));
        medium_list.push(MEDIUM_FAMILY.to_owned());
    }
    // Добавляем системный полужирный в конец пропорциональной семьи.
    if let Some(list) = fonts.families.get(&FontFamily::Proportional) {
        medium_list.extend(list.iter().cloned());
    }
    fonts.families.insert(medium_family(), medium_list);

    ctx.set_fonts(fonts);
}
