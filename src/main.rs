#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod bam;
mod file_format;
mod file_io;
mod parser;
mod pe_sig;
mod scanner;
mod strings_extractor;
mod usn_replace;
mod yara_engine;

use app::{PathsParserApp, apply_dark_theme};
use egui::{FontData, FontDefinitions, FontFamily};
use std::sync::Arc;

#[cfg(windows)]
fn configure_windows_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let semibold = FontFamily::Name("UI Semibold".into());
    let fallback = fonts.families[&FontFamily::Proportional].clone();
    fonts.families.insert(semibold.clone(), fallback);
    let faces: [(_, _, &[u8]); 3] = [
        (
            "inter",
            FontFamily::Proportional,
            include_bytes!("../assets/fonts/Inter-400.ttf"),
        ),
        (
            "semibold",
            semibold,
            include_bytes!("../assets/fonts/Inter-600.ttf"),
        ),
        (
            "jetbrains",
            FontFamily::Monospace,
            include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf"),
        ),
    ];
    for (name, family, bytes) in faces {
        fonts
            .font_data
            .insert(name.into(), Arc::new(FontData::from_static(bytes)));
        fonts
            .families
            .entry(family)
            .or_default()
            .insert(0, name.into());
    }
    ctx.set_fonts(fonts);
}

fn main() -> eframe::Result<()> {
    pe_sig::enforce_admin_or_exit();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("")
            .with_inner_size([1380.0, 840.0])
            .with_min_inner_size([780.0, 520.0]),
        ..Default::default()
    };

    eframe::run_native(
        "File inspection",
        options,
        Box::new(move |cc| {
            #[cfg(windows)]
            configure_windows_fonts(&cc.egui_ctx);
            apply_dark_theme(&cc.egui_ctx);
            Ok(Box::new(PathsParserApp::new()))
        }),
    )
}
