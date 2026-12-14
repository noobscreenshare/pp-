use super::*;
mod usn_view;
use egui::{Align2, ScrollArea, Ui, UiBuilder, pos2, vec2};
pub(super) use usn_view::UsnView;

const PURPLE: Color32 = Color32::from_rgb(204, 174, 245);
const ORANGE: Color32 = Color32::from_rgb(246, 173, 106);
const ROW: f32 = 31.0;

fn bold(size: f32) -> FontId {
    FontId::new(size, egui::FontFamily::Name("UI Semibold".into()))
}

fn check(
    ui: &mut Ui,
    key: &str,
    label: &str,
    count: Option<usize>,
    color: Color32,
    checked: bool,
) -> egui::Response {
    let font = FontId::proportional(13.0);
    let text = ui.painter().layout_no_wrap(label.into(), font, color);
    let number = count.map(|n| {
        ui.painter()
            .layout_no_wrap(format_number(n), FontId::proportional(12.0), TEXT_MUTED)
    });
    let width = 25.0 + text.size().x + number.as_ref().map_or(0.0, |n| n.size().x + 7.0);
    let (rect, response) = ui.allocate_exact_size(vec2(width, 26.0), Sense::click());
    let id = ui.make_persistent_id(key);
    let t = ui.ctx().animate_bool_responsive(id, checked);
    let hover = ui
        .ctx()
        .animate_bool_responsive(id.with("hover"), response.hovered());
    let p = ui.painter();
    let square = Rect::from_center_size(rect.left_center() + vec2(8.0, 0.0), Vec2::splat(15.0));
    p.rect_filled(square, 3, lerp_color(BG_HEADER, PURE_WHITE_FILL, t));
    p.rect_stroke(
        square,
        3,
        Stroke::new(1.2, lerp_color(TEXT_MUTED, PURE_WHITE_FILL, hover.max(t))),
        StrokeKind::Inside,
    );
    if t > 0.1 {
        let c = square.center();
        p.add(egui::Shape::line(
            vec![
                c + vec2(-4.0, 0.0) * t,
                c + vec2(-1.0, 3.0) * t,
                c + vec2(4.0, -3.0) * t,
            ],
            Stroke::new(1.8, TEXT_ON_WHITE),
        ));
    }
    let start = rect.left_center() + vec2(23.0, 0.0);
    let end = start.x + text.size().x + 6.0;
    p.galley(start - vec2(0.0, text.size().y * 0.5), text, color);
    if let Some(n) = number {
        p.galley(pos2(end, start.y - n.size().y * 0.5), n, TEXT_MUTED);
    }
    response.on_hover_cursor(CursorIcon::PointingHand)
}

impl PathsParserApp {
    fn filter_menu(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        ui.set_min_width(215.0);
        ui.label(RichText::new("File type").color(TEXT_MUTED));
        ui.horizontal_wrapped(|ui| {
            for kind in [
                TypeFilter::Any,
                TypeFilter::Exes,
                TypeFilter::Dlls,
                TypeFilter::Drivers,
                TypeFilter::PackedPe,
                TypeFilter::ExtensionMismatch,
                TypeFilter::Folders,
            ] {
                if ui
                    .selectable_value(&mut self.type_filter, kind, kind.label())
                    .changed()
                {
                    if kind == TypeFilter::Folders {
                        self.ignore_folders = false;
                        self.recompute_counts();
                    }
                    self.filter_dirty = true;
                }
            }
        });
        if ui
            .selectable_label(
                self.filters.contains(&FileFilter::NotMz),
                format!("Not MZ   {}", self.count_not_mz),
            )
            .clicked()
        {
            self.set_file_filter(FileFilter::NotMz);
        }
        if self.filters.contains(&FileFilter::Deleted) {
            self.filter_dirty |= ui
                .checkbox(
                    &mut self.deleted_usn_only,
                    format!("USN / Executed   {}", self.count_deleted_with_usn),
                )
                .changed();
        }
        ui.separator();
        ui.label(RichText::new("USN events").color(TEXT_MUTED));
        ui.horizontal_wrapped(|ui| {
            for (filter, name) in [
                (ReplaceFilter::All, "Any"),
                (ReplaceFilter::Copy, "Copy"),
                (ReplaceFilter::Type, "Type"),
                (ReplaceFilter::Explorer, "Move"),
                (ReplaceFilter::Delete, "Delete"),
            ] {
                if ui
                    .selectable_value(&mut self.replace_filter, filter, name)
                    .changed()
                {
                    self.filter_dirty = true;
                    if filter == ReplaceFilter::Delete && !self.usn_include_deletes {
                        self.usn_include_deletes = true;
                        self.invalidate_replace_scan();
                    }
                    if filter != ReplaceFilter::All
                        && self.usn_report.is_none()
                        && !self.entries.is_empty()
                    {
                        self.start_usn_scan(ctx);
                    }
                }
            }
        });
        self.usn_options(ui, ctx);
        ui.separator();
        if ui.button("Reset filters").clicked() {
            self.set_file_filter(FileFilter::All);
            self.type_filter = TypeFilter::Any;
            self.search_query.clear();
            self.deleted_usn_only = false;
            ui.close();
        }
    }

    fn usn_options(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let strict = ui
            .checkbox(&mut self.usn_strict_matching, "Strict matching")
            .on_hover_text("Require stronger evidence for Move, Copy and Type. May omit incomplete events and Type when deleted contents cannot be checked. Turn off to inspect more candidates.")
            .changed();
        let deletes = ui
            .checkbox(&mut self.usn_include_deletes, "Include deletes")
            .on_hover_text("Show standalone file deletions too. A deletion alone is not counted as a replacement.")
            .changed();
        if strict || deletes {
            if !self.usn_include_deletes && self.usn_view.kind == Some(ReplaceType::Delete) {
                self.usn_view.kind = None;
                self.usn_view.clear_results();
            }
            if !self.usn_include_deletes && self.replace_filter == ReplaceFilter::Delete {
                self.replace_filter = ReplaceFilter::All;
                self.filter_dirty = true;
            }
            if self.invalidate_replace_scan() || self.usn_view.open {
                self.start_usn_scan(ctx);
            }
        }
    }

    fn tools(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let busy = self.path_scanning || self.yara_rescanning;
        ui.add_enabled_ui(!busy, |ui| {
            if ui.button(DEFAULT_SEARCH_RESULTS_PATH).clicked() {
                self.start_scan_file(Path::new(DEFAULT_SEARCH_RESULTS_PATH), ctx);
                ui.close();
            }
            if ui.button("Scan folder…").clicked() {
                ui.close();
                if let Some(p) = rfd::FileDialog::new().pick_folder() {
                    self.start_folder_scan(p, ctx);
                }
            }
            if ui.button("YARA rules…").clicked() {
                self.yara_modal_open = true;
                ui.close();
            }
        });
        ui.separator();
        if ui
            .add_enabled(
                !self.filtered_indices.is_empty(),
                egui::Button::new("Export visible files…"),
            )
            .clicked()
        {
            self.export_files_txt();
            ui.close();
        }
        if ui
            .add_enabled(
                self.usn_report.is_some(),
                egui::Button::new("Export USN events…"),
            )
            .clicked()
        {
            self.export_replaces_txt(self.replace_filter);
            ui.close();
        }
        if (self.usn_report.is_some() || self.usn_scanning) && ui.button("USN report…").clicked()
        {
            self.usn_view.open = true;
            ui.close();
        }
        ui.separator();
        ui.label(format!("Boot   {}", self.boot_time_display));
        for (drive, result) in &self.usn_activity_by_drive {
            if let Err(error) = result {
                ui.colored_label(
                    TAG_WARN_FG,
                    format!("{}: {error}", (*drive as char).to_ascii_uppercase()),
                );
            }
        }
        if ui.button("Full screen    F11").clicked() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(
                !ctx.input(|i| i.viewport().fullscreen.unwrap_or(false)),
            ));
            ui.close();
        }
        ui.menu_button("Font licenses", |ui| {
            ui.set_width(320.0);
            ScrollArea::vertical().max_height(280.0).show(ui, |ui| {
                ui.label(include_str!("../../assets/fonts/Inter-OFL.txt"));
                ui.separator();
                ui.label(include_str!("../../assets/fonts/JetBrainsMono-OFL.txt"));
            });
        });
    }

    fn toolbar(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let wide = ui.available_width() >= 1010.0;
        ui.spacing_mut().item_spacing = vec2(14.0, 5.0);
        let busy = self.path_scanning || self.yara_rescanning;
        ui.horizontal(|ui| {
            if draw_animated_button(ui, "open", "Open dump", true, !busy).clicked()
                && let Some(p) = rfd::FileDialog::new()
                    .add_filter("Dump / Text", &["txt", "log", "csv"])
                    .pick_file()
            {
                self.start_scan_file(&p, ctx);
            }
            let search_width = (ui.available_width() - if wide { 674.0 } else { 434.0 }).max(120.0);
            let search = ui.add_sized(
                [search_width, 30.0],
                egui::TextEdit::singleline(&mut self.search_query)
                    .hint_text("Search path, hash or signer")
                    .margin(Margin::symmetric(10, 6)),
            );
            if ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::F)) {
                search.request_focus();
            }
            self.filter_dirty |= search.changed();
            let extra = self.type_filter != TypeFilter::Any
                || self.replace_filter != ReplaceFilter::All
                || self.filters.contains(&FileFilter::NotMz)
                || self.deleted_usn_only;
            ui.menu_button(if extra { "Filters •" } else { "Filters" }, |ui| {
                self.filter_menu(ui, ctx)
            });
            if wide {
                self.base_checks(ui);
            }
            let mut window = self.usn_window;
            egui::ComboBox::from_id_salt("period")
                .selected_text(window.label())
                .width(112.0)
                .show_ui(ui, |ui| {
                    for w in [UsnTimeWindow::SinceBoot, UsnTimeWindow::FullJournal] {
                        ui.selectable_value(&mut window, w, w.label());
                    }
                });
            self.set_usn_window(window, ctx);
            if draw_animated_button(
                ui,
                "scan",
                if self.usn_scanning {
                    "Scanning…"
                } else {
                    "Scan replacements"
                },
                true,
                !busy && !self.entries.is_empty(),
            )
            .on_hover_text("Open the USN replacement report for loaded paths. Use Rescan to refresh existing results.")
            .clicked()
            {
                self.usn_view.open = true;
                if self.usn_report.is_none() && !self.usn_scanning {
                    self.start_usn_scan(ctx);
                }
            }
            ui.menu_button("Tools", |ui| self.tools(ui, ctx));
        });
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = if wide {
                (ui.available_width() * 0.023).min(42.0)
            } else {
                12.0
            };
            for (filter, label, count, color) in [
                (
                    FileFilter::All,
                    "All",
                    self.count_visible_total,
                    TEXT_PRIMARY,
                ),
                (FileFilter::Signed, "Signed", self.count_signed, TAG_OK_FG),
                (
                    FileFilter::Unsigned,
                    "Unsigned",
                    self.count_unsigned,
                    TAG_CRIT_FG,
                ),
                (
                    FileFilter::Deleted,
                    "Deleted",
                    self.count_deleted,
                    TAG_WARN_FG,
                ),
                (FileFilter::Packed, "Packed", self.count_packed, PURPLE),
                (FileFilter::YaraHits, "YARA", self.count_yara, TAG_CRIT_FG),
                (
                    FileFilter::Replaced,
                    "Replaced",
                    self.count_replaced,
                    ORANGE,
                ),
            ] {
                let active = if filter == FileFilter::All {
                    self.filters.is_empty()
                } else {
                    self.filters.contains(&filter)
                };
                if check(ui, label, label, Some(count), color, active).clicked() {
                    if filter == FileFilter::All || self.filters.is_empty() {
                        self.set_file_filter(filter);
                    } else if active {
                        self.filters.retain(|f| *f != filter);
                    } else {
                        self.filters.push(filter);
                    }
                    if !self.filters.contains(&FileFilter::Deleted) {
                        self.deleted_usn_only = false;
                    }
                    if filter == FileFilter::Replaced
                        && !active
                        && self.usn_report.is_none()
                        && !self.entries.is_empty()
                    {
                        self.start_usn_scan(ctx);
                    }
                    self.filter_dirty = true;
                }
            }
            if !wide {
                self.base_checks(ui);
            }
        });
    }

    fn base_checks(&mut self, ui: &mut Ui) {
        let noise = check(
            ui,
            "clean",
            "Clean noise",
            None,
            TEXT_PRIMARY,
            self.clean_noise,
        )
        .on_hover_text(format!(
            "{} verified cache and build files. Missing and flagged files stay visible.",
            self.count_hidden_noise
        ))
        .clicked();
        let folders = check(
            ui,
            "folders",
            "Ignore folders",
            None,
            TEXT_PRIMARY,
            self.ignore_folders,
        )
        .clicked();
        if noise || folders {
            self.clean_noise ^= noise;
            self.ignore_folders ^= folders;
            if self.ignore_folders && self.type_filter == TypeFilter::Folders {
                self.type_filter = TypeFilter::Any;
            }
            self.recompute_counts();
            self.filter_dirty = true;
        }
    }

    pub(super) fn draw_workspace(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        if self.usn_view.open {
            self.usn_page(ui, ctx);
            return;
        }
        egui::Panel::top("actions")
            .frame(
                Frame::NONE
                    .fill(BG_HEADER)
                    .inner_margin(Margin::symmetric(16, 9)),
            )
            .show(ui, |ui| {
                self.toolbar(ui, ctx);
                if let Some(err) = self.error_banner.clone() {
                    ui.horizontal(|ui| {
                        if ui.small_button("Dismiss").clicked() {
                            self.error_banner = None;
                        }
                        ui.add(egui::Label::new(RichText::new(&err).color(TAG_CRIT_FG)).truncate())
                            .on_hover_text(err);
                    });
                }
            });
        if self.filter_dirty {
            self.rebuild_filtered();
            if self
                .selected_entry
                .is_some_and(|idx| !self.filtered_indices.contains(&idx))
            {
                self.selected_entry = None;
            }
        }
        egui::Panel::bottom("status")
            .frame(
                Frame::NONE
                    .fill(BG_HEADER)
                    .inner_margin(Margin::symmetric(16, 5)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if self.path_scanning || self.yara_rescanning {
                        if ui.small_button("Cancel").clicked() {
                            self.progress.request_cancel();
                        }
                        ui.label(format!(
                            "{} / {}",
                            self.progress.processed.load(Ordering::Relaxed),
                            self.progress.total.load(Ordering::Relaxed)
                        ));
                    } else {
                        ui.label(format!(
                            "{} files",
                            format_number(self.filtered_indices.len())
                        ));
                    }
                    if self.usn_activity_cancel.is_some() || self.usn_scanning {
                        ui.spinner();
                    }
                    if let Some(report) = &self.usn_report
                        && !report.drive_errors.is_empty()
                    {
                        ui.colored_label(TAG_WARN_FG, "Partial USN coverage")
                            .on_hover_text(report.drive_errors.join("\n"));
                    } else if self.usn_activity_by_drive.values().any(Result::is_err) {
                        ui.colored_label(TAG_WARN_FG, "USN unavailable")
                            .on_hover_text("See Tools for drive errors");
                    }
                    ui.add(
                        egui::Label::new(
                            RichText::new(&self.status_message)
                                .color(TEXT_MUTED)
                                .size(12.0),
                        )
                        .truncate(),
                    )
                    .on_hover_text(&self.status_message);
                });
            });
        egui::CentralPanel::default()
            .frame(Frame::NONE.fill(BG_CANVAS))
            .show(ui, |ui| {
                let bounds = ui.available_rect_before_wrap();
                if !self.yara_modal_open
                    && !ctx.egui_wants_keyboard_input()
                    && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
                {
                    self.selected_entry = None;
                }
                let selected = self.selected_entry.filter(|&i| i < self.entries.len());
                let mut table = bounds;
                let visibility = ctx.animate_bool_with_time(
                    ui.make_persistent_id("inspector-visible"),
                    selected.is_some(),
                    0.15,
                );
                if let Some(index) = selected {
                    let divider = self.divider(ui, bounds);
                    table.max.x = divider - 4.0;
                    let pane = Rect::from_min_max(pos2(divider + 4.0, bounds.top()), bounds.max);
                    let mut inspector =
                        ui.new_child(UiBuilder::new().id_salt("inspector").max_rect(pane));
                    inspector.set_clip_rect(pane);
                    Frame::NONE
                        .fill(BG_SURFACE)
                        .inner_margin(Margin::symmetric(14, 10))
                        .show(&mut inspector, |ui| {
                            ui.set_min_size(ui.available_size());
                            ui.set_opacity(visibility);
                            self.inspector(ui, index, ctx);
                        });
                }
                let mut body = ui.new_child(UiBuilder::new().id_salt("files").max_rect(table));
                body.set_clip_rect(table);
                self.table(&mut body);
            });
    }

    fn divider(&mut self, ui: &mut Ui, bounds: Rect) -> f32 {
        let max_width = (bounds.width() - 360.0).max(340.0);
        let width = self.inspector_width.clamp(340.0, max_width);
        let x = bounds.right() - width;
        let hit = Rect::from_center_size(pos2(x, bounds.center().y), vec2(9.0, bounds.height()));
        let drag = ui
            .interact(hit, ui.scope_id().with("split"), Sense::drag())
            .on_hover_cursor(CursorIcon::ResizeHorizontal);
        if drag.double_clicked() {
            self.inspector_width = 480.0;
        }
        if drag.dragged()
            && let Some(pos) = drag.interact_pointer_pos()
        {
            let offset = *self.inspector_drag_anchor.get_or_insert_with(|| {
                ui.input(|i| i.pointer.press_origin())
                    .map_or(0.0, |p| p.x - x)
            });
            self.inspector_width = (bounds.right() - pos.x + offset).clamp(340.0, max_width);
        } else {
            self.inspector_drag_anchor = None;
        }
        let x = bounds.right() - self.inspector_width.clamp(340.0, max_width);
        let color = if drag.hovered() || drag.dragged() {
            TEXT_SECONDARY
        } else {
            BORDER_SUBTLE
        };
        ui.painter()
            .vline(x, bounds.y_range(), Stroke::new(1.0, color));
        x
    }

    fn table_header(
        &mut self,
        ui: &mut Ui,
        header: Rect,
        columns: &[(SortColumn, &str, f32, f32)],
        scroll: f32,
    ) {
        ui.painter().hline(
            header.x_range(),
            header.bottom(),
            Stroke::new(1.0, BORDER_SUBTLE),
        );
        for &(key, title, left, size) in columns {
            let rect = cell(header.translate(vec2(-scroll, 0.)), left, size);
            let mut click = rect.intersect(header);
            if key == SortColumn::Path {
                click.max.x -= 7.;
            }
            if key == SortColumn::Signature {
                click.min.x += 7.;
            }
            let res = ui
                .interact(click, ui.scope_id().with(title), Sense::click())
                .on_hover_cursor(CursorIcon::PointingHand);
            if res.clicked() {
                self.sort_asc = if self.sort_col == key {
                    !self.sort_asc
                } else {
                    matches!(
                        key,
                        SortColumn::Path | SortColumn::Kind | SortColumn::Signature
                    )
                };
                self.sort_col = key;
                self.filter_dirty = true;
            }
            let active = self.sort_col == key;
            let arrow = if !active {
                ""
            } else if self.sort_asc {
                " ↑"
            } else {
                " ↓"
            };
            cell_text(
                ui,
                rect,
                &format!("{title}{arrow}"),
                bold(12.0),
                if res.hovered() || active {
                    TEXT_PRIMARY
                } else {
                    TEXT_SECONDARY
                },
            );
        }
        let width = columns[0].3;
        let x = header.left() + width - scroll;
        let hit = Rect::from_center_size(pos2(x, header.center().y), vec2(14., header.height()));
        let handle = ui
            .interact(
                hit.intersect(header),
                ui.scope_id().with("path_width"),
                Sense::click_and_drag(),
            )
            .on_hover_cursor(CursorIcon::ResizeHorizontal)
            .on_hover_text("Drag to resize Path · Double-click for automatic width");
        if handle.double_clicked() {
            self.path_width = None;
            ui.ctx().request_repaint();
        }
        if let Some(delta) = handle.total_drag_delta() {
            let origin = *self.path_drag_origin.get_or_insert(width);
            self.path_width = Some((origin + delta.x).clamp(140., header.width() - 8.));
            ui.ctx().request_repaint();
        } else {
            self.path_drag_origin = None;
        }
        let active = handle.hovered() || handle.dragged();
        ui.painter().with_clip_rect(header).vline(
            x,
            header.shrink(8.).y_range(),
            Stroke::new(
                if active { 2. } else { 1. },
                if active { TEXT_PRIMARY } else { TEXT_MUTED },
            ),
        );
    }

    fn table(&mut self, ui: &mut Ui) {
        let available = ui.available_width() - 14.0;
        let columns = columns(available, self.path_width);
        let width = columns
            .last()
            .map_or(available, |c| c.2 + c.3)
            .max(available);
        ui.spacing_mut().item_spacing.y = 0.0;
        let (header, _) = ui.allocate_exact_size(vec2(available, 35.0), Sense::hover());
        if self.filtered_indices.is_empty() {
            self.table_header(ui, header, &columns, 0.);
            let center = ui.available_rect_before_wrap().center();
            let message = if self.path_scanning {
                "Scanning…"
            } else if self.entries.is_empty() {
                "Drop a dump or folder here"
            } else {
                "No files match the filters"
            };
            ui.painter().text(
                center - vec2(0.0, 18.0),
                Align2::CENTER_CENTER,
                message,
                bold(16.0),
                TEXT_PRIMARY,
            );
            if self.entries.is_empty() && !self.path_scanning {
                let target = Rect::from_center_size(center + vec2(0.0, 22.0), vec2(204.0, 32.0));
                if ui
                    .put(target, egui::Button::new(DEFAULT_SEARCH_RESULTS_PATH))
                    .clicked()
                {
                    self.start_scan_file(Path::new(DEFAULT_SEARCH_RESULTS_PATH), ui.ctx());
                }
            }
            return;
        }
        let mut clicked = None;
        ui.spacing_mut().scroll.dormant_handle_opacity = 0.48;
        ui.spacing_mut().scroll.floating_width = 4.;
        let mut scroll = 0.0;
        ScrollArea::both()
            .id_salt("file_rows")
            .auto_shrink([false, false])
            .show_rows(ui, ROW, self.filtered_indices.len(), |ui, range| {
                scroll = header.left() - ui.max_rect().left();
                ui.set_min_width(width);
                for row in range {
                    let idx = self.filtered_indices[row];
                    let e = &self.entries[idx];
                    let (rect, res) = ui.allocate_exact_size(vec2(width, ROW), Sense::click());
                    let selected = self.selected_entry == Some(idx);
                    if res.clicked() {
                        clicked = Some(idx);
                    }
                    let (status, color) = status_style(e);
                    let tint = if color == TEXT_SECONDARY {
                        BG_CANVAS
                    } else {
                        lerp_color(BG_CANVAS, color, 0.077)
                    };
                    let hover = ui
                        .ctx()
                        .animate_bool_responsive(ui.scope_id().with(("row", row)), res.hovered());
                    let fill = lerp_color(BG_CANVAS, BG_ROW_HOVER, hover);
                    let select = ui
                        .ctx()
                        .animate_bool_responsive(ui.scope_id().with(("select", row)), selected);
                    let fill = lerp_color(fill, BG_ROW_SELECTED, select);
                    ui.painter().rect_filled(rect, 0, fill);
                    let path_rect = cell(rect, 0.0, columns[0].3);
                    ui.painter().rect_filled(
                        path_rect,
                        0,
                        lerp_color(fill, tint, if selected { 0.25 } else { 1.0 - hover * 0.6 }),
                    );
                    if selected {
                        ui.painter().vline(
                            rect.left() + 2.0,
                            rect.y_range(),
                            Stroke::new(3.0, TEXT_PRIMARY),
                        );
                    }
                    ui.painter().hline(
                        rect.x_range(),
                        rect.bottom(),
                        Stroke::new(1.0, BORDER_ROW_LINE),
                    );
                    let mut area = path_rect.shrink2(vec2(14., 0.));
                    if e.is_directory {
                        folder_icon(ui.painter(), &mut area);
                    }
                    paint_path(ui.painter(), area, &e.path, 13.);
                    for &(key, _, left, size) in &columns[1..] {
                        let cell_rect = cell(rect, left, size);
                        if !ui.is_rect_visible(cell_rect) {
                            continue;
                        }
                        let (value, fg) = match key {
                            SortColumn::Signature => (status.to_owned(), color),
                            SortColumn::Status => (e.presence.label().to_string(), TEXT_SECONDARY),
                            SortColumn::Kind => (
                                if e.exists {
                                    e.display_type_label()
                                } else {
                                    "—"
                                }
                                .to_owned(),
                                TEXT_SECONDARY,
                            ),
                            SortColumn::Usn => (
                                e.usn_activity
                                    .as_ref()
                                    .map_or_else(|| "—".into(), |u| format_number(u.action_count)),
                                TEXT_PRIMARY,
                            ),
                            SortColumn::LastActivity => (
                                e.usn_activity
                                    .as_ref()
                                    .and_then(|u| u.last_timestamp_str.split_whitespace().last())
                                    .unwrap_or("—")
                                    .to_owned(),
                                TEXT_SECONDARY,
                            ),
                            SortColumn::Replace => (
                                e.replace_types
                                    .iter()
                                    .map(|r| r.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", "),
                                ORANGE,
                            ),
                            SortColumn::Entropy => (
                                e.entropy.map_or_else(|| "—".into(), |v| format!("{v:.2}")),
                                TEXT_SECONDARY,
                            ),
                            SortColumn::Detections => indicator(e),
                            SortColumn::Path => unreachable!(),
                        };
                        let font = FontId::proportional(13.0);
                        cell_text(
                            ui,
                            cell_rect,
                            if value.is_empty() { "—" } else { &value },
                            font,
                            if value.is_empty() { TEXT_MUTED } else { fg },
                        );
                    }
                    res.clone().on_hover_ui(|ui| {
                        ui.label(format!(
                            "{}\n{}  ·  {}",
                            e.path,
                            e.presence.label(),
                            e.usn_activity.as_ref().map_or_else(
                                || "No USN record".into(),
                                |u| format!("{} · {}", u.last_action, u.last_timestamp_str)
                            )
                        ));
                    });
                    res.context_menu(|ui| {
                        if ui.button("Copy path").clicked() {
                            copy_to_clipboard(&e.path);
                            ui.close();
                        }
                        if let Some(hash) = &e.sha256 {
                            if ui.button("Copy SHA-256").clicked() {
                                copy_to_clipboard(hash);
                                ui.close();
                            }
                            if ui.button("VirusTotal ↗").clicked() {
                                virus_total(hash);
                                ui.close();
                            }
                        }
                        if ui
                            .button(if e.exists {
                                "Open in Explorer"
                            } else {
                                "Open parent folder"
                            })
                            .clicked()
                        {
                            if let Err(message) = open_location(e) {
                                self.error_banner = Some(message);
                            }
                            ui.close();
                        }
                    });
                }
            });
        self.table_header(ui, header, &columns, scroll);
        if let Some(index) = clicked {
            self.select_file_entry(index);
        }
    }

    fn inspector(&mut self, ui: &mut Ui, index: usize, ctx: &egui::Context) {
        let e = &self.entries[index];
        let (status, color) = status_style(e);
        let id = ui.scope_id().with(index);
        ui.horizontal(|ui| {
            let (title, _) =
                ui.allocate_exact_size(vec2(ui.available_width() - 136.0, 26.0), Sense::hover());
            ui.painter()
                .with_clip_rect(title.intersect(ui.clip_rect()))
                .text(
                    title.left_center(),
                    Align2::LEFT_CENTER,
                    fitted(
                        ui.painter(),
                        if split_dir_and_name(&e.path).1.is_empty() {
                            &e.path
                        } else {
                            split_dir_and_name(&e.path).1
                        },
                        &bold(17.),
                        title.width(),
                        false,
                    ),
                    bold(17.0),
                    TEXT_PRIMARY,
                );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("×").on_hover_text("Close   Esc").clicked() {
                    self.selected_entry = None;
                }
                ui.colored_label(color, status);
            });
        });
        ui.horizontal(|ui| {
            if draw_small_mono_btn(
                ui,
                if e.exists {
                    "Open in Explorer"
                } else {
                    "Open parent folder"
                },
            )
            .clicked()
                && let Err(message) = open_location(e)
            {
                self.error_banner = Some(message);
            }
            if draw_small_mono_btn(ui, "Copy path").clicked() {
                copy_to_clipboard(&e.path);
            }
        });
        let (mut path, response) =
            ui.allocate_exact_size(vec2(ui.available_width(), 19.), Sense::hover());
        if e.is_directory {
            folder_icon(ui.painter(), &mut path);
        }
        paint_path(ui.painter(), path, &e.path, 13.);
        response.on_hover_text(&e.path);
        let location = e.path.clone();
        let is_directory = e.is_directory;
        let exists = e.exists;
        ui.separator();
        ScrollArea::vertical()
            .id_salt(id)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if !is_directory {
                    section(
                        ui,
                        "USN history",
                        &self.entries[index]
                            .usn_activity
                            .as_ref()
                            .map_or_else(String::new, |u| {
                                format!(
                                    "Actions {}   ·   Renames {}",
                                    u.action_count, u.rename_count
                                )
                            }),
                        true,
                        |ui| {
                            self.request_file_history(&location, false, ctx);
                            ui.horizontal_wrapped(|ui| {
                                ui.label(self.usn_window.label());
                                if draw_small_mono_btn(ui, "Refresh").clicked() {
                                    self.request_file_history(&location, true, ctx);
                                }
                                if let Some(history) = &self.active_file_history
                                    && draw_small_mono_btn(ui, "Copy history").clicked()
                                {
                                    copy_to_clipboard(&history.format_clipboard());
                                }
                            });
                            if let Some(history) = &self.active_file_history {
                                history_view(ui, history);
                            } else {
                                ui.spinner();
                            }
                            if let Some(report) = &self.usn_report
                                && let Some(matches) =
                                    report.by_full_path.get(&self.entries[index].path_lower)
                            {
                                for &i in matches {
                                    finding_details(ui, &report.findings[i], !exists);
                                }
                            }
                        },
                    );
                }
                if exists && !is_directory {
                    let hint = self.entries[index]
                        .packer_verdict()
                        .unwrap_or("")
                        .to_owned();
                    section(ui, "Strings & Packing", &hint, false, |ui| {
                        self.request_file_strings(&location, ctx);
                        self.strings_view(ui, index);
                    });
                }
                let e = &self.entries[index];
                section(
                    ui,
                    "File details",
                    if e.exists { e.display_type_label() } else { "" },
                    false,
                    |ui| file_details(ui, e),
                );
            });
    }

    fn strings_view(&mut self, ui: &mut Ui, index: usize) {
        let e = &self.entries[index];
        if let Some(pk) = &e.packing {
            packing(ui, pk);
        }
        if let Some(entropy) = e.entropy {
            ui.label(format!("Entropy    {entropy:.2} / 8"))
                .on_hover_text(FILE_ENTROPY_HINT);
        }
        self.strings_filter_dirty |= ui
            .add(
                egui::TextEdit::singleline(&mut self.strings_query)
                    .desired_width(f32::INFINITY)
                    .hint_text("Filter strings"),
            )
            .changed();
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(5.0, 4.0);
            for preset in [
                StringsPreset::All,
                StringsPreset::MemoryInjection,
                StringsPreset::MinecraftClicker,
                StringsPreset::NetworkUrls,
                StringsPreset::PdbPaths,
                StringsPreset::Packing,
            ] {
                if draw_mono_pill(
                    ui,
                    preset.label(),
                    preset.label(),
                    self.strings_preset == preset,
                )
                .clicked()
                {
                    self.strings_preset = preset;
                    self.strings_filter_dirty = true;
                }
            }
        });
        if self.strings_filter_dirty {
            self.rebuild_filtered_strings();
        }
        let Some(report) = &self.active_strings_report else {
            ui.spinner();
            return;
        };
        if let Some(error) = &report.error {
            ui.colored_label(TAG_CRIT_FG, error);
            return;
        }
        let count = self.filtered_string_indices.len();
        ui.label(format!(
            "{} of {} strings   ·   {} ms",
            format_number(count),
            format_number(report.strings.len()),
            report.elapsed_ms
        ));
        if report.limited {
            ui.colored_label(TAG_WARN_FG, "Partial extraction");
        }
        let draw_string = |ui: &mut Ui, values: [&str; 3], header: bool| {
            let (rect, res) = ui.allocate_exact_size(
                vec2(ui.available_width(), 19.),
                if header {
                    Sense::hover()
                } else {
                    Sense::click()
                },
            );
            let p = ui.painter();
            if !header && res.hovered() {
                p.rect_filled(rect, 3., BG_ROW_HOVER);
            }
            for (i, (left, width)) in [(0., 90.), (90., 74.), (164., rect.width() - 164.)]
                .into_iter()
                .enumerate()
            {
                let area = cell(rect, left, width);
                let font = if header {
                    bold(12.)
                } else if i == 0 {
                    FontId::monospace(11.5)
                } else {
                    FontId::proportional(13.)
                };
                let color = if !header && i == 2 {
                    TEXT_PRIMARY
                } else {
                    TEXT_SECONDARY
                };
                p.with_clip_rect(area.intersect(ui.clip_rect())).text(
                    area.left_center(),
                    Align2::LEFT_CENTER,
                    values[i],
                    font,
                    color,
                );
            }
            res
        };
        draw_string(ui, ["Offset", "Encoding", "String"], true);
        ScrollArea::vertical()
            .id_salt("strings")
            .max_height(320.0)
            .show_rows(ui, 19.0, count, |ui, range| {
                for row in range {
                    let item = &report.strings[self.filtered_string_indices[row]];
                    let enc = if item.is_wide { "UTF-16LE" } else { "ASCII" };
                    if draw_string(
                        ui,
                        [&format!("0x{:08X}", item.offset), enc, &item.text],
                        false,
                    )
                    .on_hover_text(&item.text)
                    .clicked()
                    {
                        copy_to_clipboard(&item.text);
                    }
                }
            });
    }
}

fn columns(width: f32, manual: Option<f32>) -> Vec<(SortColumn, &'static str, f32, f32)> {
    use SortColumn::*;
    let mut result = vec![(Path, "Path", 0.0, width)];
    for (min, key, title, size) in [
        (260.0, Signature, "Status", 103.0),
        (660.0, Kind, "Type", 98.0),
        (1180.0, Status, "Presence", 132.0),
        (1070.0, Entropy, "Entropy", 86.0),
        (340.0, Usn, "USN", 67.0),
        (790.0, Replace, "Replace", 118.0),
        (940.0, Detections, "Indicators", 128.0),
        (485.0, LastActivity, "Last activity", 115.0),
    ] {
        if width >= min {
            result[0].3 -= size;
            result.push((key, title, 0.0, size));
        }
    }
    if let Some(w) = manual {
        result[0].3 = w.min(width - 8.).max(140.);
    }
    let mut offset = 0.0;
    for (_, _, left, size) in &mut result {
        *left = offset;
        offset += *size;
    }
    result
}

fn cell(row: Rect, left: f32, width: f32) -> Rect {
    Rect::from_min_size(row.min + vec2(left, 0.0), vec2(width, row.height()))
}

fn cell_text(ui: &Ui, rect: Rect, value: &str, font: FontId, color: Color32) {
    let clip = rect.shrink2(vec2(7.0, 0.0)).intersect(ui.clip_rect());
    ui.painter().with_clip_rect(clip).text(
        rect.left_center() + vec2(9.0, 0.0),
        Align2::LEFT_CENTER,
        value,
        font,
        color,
    );
}

fn fitted(p: &egui::Painter, text: &str, font: &FontId, width: f32, directory: bool) -> String {
    if text.is_empty() || width <= 0. {
        return String::new();
    }
    thread_local! {
        static WIDTH_CACHE: std::cell::RefCell<HashMap<egui::Id, String>> = std::cell::RefCell::new(HashMap::new());
    }
    let key = egui::Id::unique((
        text,
        font,
        width.to_bits(),
        directory,
        p.ctx().pixels_per_point().to_bits(),
    ));
    if let Some(value) = WIDTH_CACHE.with_borrow(|cache| cache.get(&key).cloned()) {
        return value;
    }
    let value = fit_uncached(p, text, font, width, directory);
    WIDTH_CACHE.with_borrow_mut(|cache| {
        if cache.len() >= 1024 {
            cache.clear();
        }
        cache.insert(key, value.clone());
    });
    value
}

fn fit_uncached(
    p: &egui::Painter,
    text: &str,
    font: &FontId,
    width: f32,
    directory: bool,
) -> String {
    let fits = |s: &str| {
        p.layout_no_wrap(s.to_owned(), font.clone(), TEXT_PRIMARY)
            .size()
            .x
            <= width
    };
    if fits(text) {
        return text.to_owned();
    }
    let offsets: Vec<_> = text
        .char_indices()
        .map(|(i, _)| i)
        .chain([text.len()])
        .collect();
    let len = offsets.len() - 1;
    let candidate = |n: usize| {
        let head = if directory {
            n.saturating_sub(1).min(3)
        } else {
            n / 2
        };
        format!(
            "{}…{}",
            &text[..offsets[head]],
            &text[offsets[len - (n - head)]..]
        )
    };
    let mut lo = 0;
    let mut hi = len;
    while lo + 1 < hi {
        let mid = (lo + hi) / 2;
        if fits(&candidate(mid)) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    if (directory && lo < 4) || (lo == 0 && !fits("…")) {
        String::new()
    } else if directory {
        let suffix = &text[offsets[len - (lo - 3)]..];
        let tail = suffix.find('\\').map_or(suffix, |i| &suffix[i..]);
        if tail.len() > 1 {
            format!("{}…{}", &text[..offsets[3]], tail)
        } else {
            candidate(lo)
        }
    } else {
        candidate(lo)
    }
}

fn folder_icon(p: &egui::Painter, area: &mut Rect) {
    let origin = area.left_center() - vec2(0., 6.5);
    let at = |x, y| origin + vec2(x, y);
    let back = Color32::from_rgb(180, 143, 78);
    let front = Color32::from_rgb(229, 198, 129);
    p.rect_filled(Rect::from_min_max(at(0., 2.), at(15., 12.)), 1.5, back);
    p.add(egui::Shape::convex_polygon(
        vec![at(0., 1.), at(1., 0.), at(6., 0.), at(9., 3.), at(0., 3.)],
        back,
        Stroke::NONE,
    ));
    p.add(egui::Shape::convex_polygon(
        vec![
            at(0., 12.),
            at(2., 5.),
            at(3., 4.5),
            at(16., 4.5),
            at(17., 5.),
            at(15., 12.),
            at(14., 13.),
            at(1., 13.),
        ],
        front,
        Stroke::NONE,
    ));
    area.min.x += 24.;
}

fn paint_path(p: &egui::Painter, rect: Rect, path: &str, size: f32) {
    let p = p.with_clip_rect(rect.intersect(p.clip_rect()));
    let font = FontId::proportional(size);
    let (dir, name) = split_dir_and_name(path);
    let (dir, name) = if name.is_empty() {
        ("", path)
    } else {
        (dir, name)
    };
    let file_font = bold(size);
    let file = p.layout_no_wrap(
        fitted(&p, name, &file_font, rect.width(), false),
        file_font,
        TEXT_PRIMARY,
    );
    let directory = fitted(&p, dir, &font, rect.width() - file.size().x - 1., true);
    let mut start = rect.left_center();
    if !directory.is_empty() {
        start.x = p
            .text(start, Align2::LEFT_CENTER, directory, font, TEXT_SECONDARY)
            .right()
            + 1.;
    }
    p.galley(start - vec2(0., file.size().y * 0.5), file, TEXT_PRIMARY);
}

fn status_style(e: &ScannedEntry) -> (&'static str, Color32) {
    match e.signature {
        SignatureStatus::Signed => ("Signed", TAG_OK_FG),
        SignatureStatus::NotSigned => ("Unsigned", TAG_CRIT_FG),
        SignatureStatus::Unverified => ("Unverified", TAG_WARN_FG),
        SignatureStatus::Deleted => ("Deleted", TAG_WARN_FG),
        SignatureStatus::NotMz | SignatureStatus::Unknown => (e.presence.label(), TEXT_SECONDARY),
        _ => (e.signature.as_str(), TAG_CRIT_FG),
    }
}

fn indicator(e: &ScannedEntry) -> (String, Color32) {
    if e.has_yara() {
        return (format!("YARA ×{}", e.yara_hits.len()), TAG_CRIT_FG);
    }
    if e.yara_incomplete {
        return ("YARA partial".into(), TAG_WARN_FG);
    }
    if e.extension_mismatch.is_some() {
        return ("Mismatch".into(), TAG_WARN_FG);
    }
    if e.damaged_pe_detail.is_some() {
        return ("PE warning".into(), TAG_WARN_FG);
    }
    if e.is_packed() {
        return ("Packed".into(), PURPLE);
    }
    if e.has_hidden_ads() {
        return ("ADS".into(), ORANGE);
    }
    if e.bam_executed_time.is_some() {
        return ("Executed".into(), TEXT_SECONDARY);
    }
    (String::new(), TEXT_SECONDARY)
}

fn section(ui: &mut Ui, title: &str, hint: &str, default: bool, body: impl FnOnce(&mut Ui)) {
    let mut state = egui::collapsing_header::CollapsingState::load_with_default_open(
        ui.ctx(),
        ui.make_persistent_id(title),
        default,
    );
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 31.0), Sense::click());
    if response.clicked() {
        state.toggle(ui);
    }
    let hover = ui
        .ctx()
        .animate_bool_responsive(response.id.with("hover"), response.hovered());
    response.on_hover_cursor(CursorIcon::PointingHand);
    let p = ui.painter();
    p.rect_filled(rect, 4, lerp_color(BG_SURFACE, BG_ROW_HOVER, hover));
    let c = rect.left_center() + vec2(9.0, 0.0);
    let turn =
        egui::emath::Rot2::from_angle(state.openness(ui.ctx()) * std::f32::consts::FRAC_PI_2);
    p.add(egui::Shape::line(
        vec![
            c + turn * vec2(-2.0, -4.0),
            c + turn * vec2(2.0, 0.0),
            c + turn * vec2(-2.0, 4.0),
        ],
        Stroke::new(1.5, TEXT_SECONDARY),
    ));
    let name = p.text(
        rect.left_center() + vec2(23.0, 0.0),
        Align2::LEFT_CENTER,
        title,
        bold(13.5),
        TEXT_PRIMARY,
    );
    let mut clip = rect.intersect(ui.clip_rect());
    clip.min.x = name.right() + 8.0;
    p.with_clip_rect(clip).text(
        rect.right_center() - vec2(6.0, 0.0),
        Align2::RIGHT_CENTER,
        hint,
        FontId::proportional(12.0),
        TEXT_MUTED,
    );
    state.show_body_unindented(ui, body);
    ui.separator();
}

fn field(ui: &mut Ui, key: &str, value: &str) {
    ui.horizontal_top(|ui| {
        let width = (ui.available_width() * 0.32).min(135.0);
        ui.allocate_ui(vec2(width, 17.0), |ui| {
            ui.set_min_width(width);
            ui.colored_label(TEXT_MUTED, key);
        });
        if ui
            .add(
                egui::Label::new(RichText::new(value).color(TEXT_PRIMARY))
                    .wrap()
                    .sense(Sense::click()),
            )
            .on_hover_cursor(CursorIcon::PointingHand)
            .on_hover_text("Copy")
            .clicked()
        {
            copy_to_clipboard(value);
        }
    });
}

fn history_view(ui: &mut Ui, h: &FileUsnHistory) {
    if let Some(err) = &h.error {
        ui.colored_label(TAG_WARN_FG, err);
    }
    if h.events.is_empty() {
        if h.error.is_none() {
            ui.label("No events in this period");
        }
        return;
    }
    let primary = h
        .primary_file_ref
        .or_else(|| h.events.last().map(|ev| ev.file_ref));
    let mut matching = h.events.iter().filter(|ev| Some(ev.file_ref) == primary);
    if let Some(first) = matching.next() {
        let last = matching.next_back().unwrap_or(first);
        let start = first.previous_path().unwrap_or_else(|| first.event_path());
        if start != last.event_path() {
            field(ui, "First known path", &start);
        }
        field(ui, "Last known path", &last.event_path());
    }
    let file_id = h
        .primary_file_ref
        .map_or_else(String::new, |id| format!("   ·   ID 0x{id:X}"));
    ui.label(
        RichText::new(format!(
            "{} events   ·   {} ms{file_id}",
            h.events.len(),
            h.elapsed_ms
        ))
        .size(11.5)
        .color(TEXT_MUTED),
    );
    let height = 82.0;
    ScrollArea::vertical()
        .id_salt("timeline")
        .max_height(380.0)
        .show_rows(ui, height, h.events.len(), |ui, range| {
            for row in range {
                let ev = &h.events[h.events.len() - 1 - row];
                let (rect, response) =
                    ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::click());
                let p = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
                p.hline(rect.x_range(), rect.top(), Stroke::new(1.0, BORDER_SUBTLE));
                let fg = if ev.action == HistoryAction::Deleted {
                    TAG_WARN_FG
                } else {
                    TEXT_PRIMARY
                };
                p.text(
                    rect.min + vec2(0.0, 6.0),
                    Align2::LEFT_TOP,
                    ev.action.label(),
                    bold(12.0),
                    fg,
                );
                p.text(
                    rect.right_top() - vec2(4.0, -6.0),
                    Align2::RIGHT_TOP,
                    &ev.timestamp_str,
                    FontId::proportional(12.0),
                    TEXT_SECONDARY,
                );
                let current = ev.event_path();
                let path_line = |label: &str, path: &str, y: f32| {
                    let mut area =
                        Rect::from_min_size(rect.min + vec2(0., y), vec2(rect.width() - 4., 19.));
                    if !label.is_empty() {
                        p.text(
                            area.left_center(),
                            Align2::LEFT_CENTER,
                            label,
                            FontId::proportional(12.),
                            TEXT_MUTED,
                        );
                        area.min.x += 38.;
                    }
                    paint_path(&p, area, path, 13.);
                };
                let paths = if let Some(old) = ev.previous_path() {
                    path_line("From", &old, 24.);
                    path_line("To", &current, 43.);
                    format!("From  {old}\nTo    {current}")
                } else {
                    path_line("", &current, 24.);
                    current
                };
                p.text(
                    rect.min + vec2(0.0, 63.0),
                    Align2::LEFT_TOP,
                    format!("USN {}   ·   ID 0x{:X}", ev.usn, ev.file_ref),
                    FontId::proportional(12.0),
                    TEXT_MUTED,
                );
                if response
                    .on_hover_text(format!("{paths}\n{}\nClick to copy", ev.reasons_str))
                    .clicked()
                {
                    copy_to_clipboard(&paths);
                }
            }
        });
}

fn finding_details(ui: &mut Ui, f: &ReplacementFinding, unavailable: bool) {
    ui.collapsing(
        format!(
            "{} ×{}   ·   {}",
            f.replace_type.as_str(),
            f.occurrence_count,
            f.timestamp_str
        ),
        |ui| {
            ui.label(f.replace_type.explanation());
            if unavailable && f.replace_type.needs_review() {
                ui.colored_label(
                    TAG_WARN_FG,
                    "File unavailable. USN cannot verify past contents.",
                );
            }
            if let Some(at) = &f.event_path {
                field(ui, "Event path", at);
            }
            if let Some(source) = &f.source_folder {
                field(ui, "Source", source);
            }
            if let Some(old) = f.before_file_ref {
                field(ui, "Original ID", &format!("0x{old:X}"));
            }
            field(ui, "Event ID", &format!("0x{:X}", f.after_file_ref));
            ui.label(f.details());
            if ui.button("Copy event").clicked() {
                copy_to_clipboard(&f.format_event());
            }
        },
    );
}

fn packing(ui: &mut Ui, pk: &PePackingInfo) {
    field(
        ui,
        "PE packing",
        pk.verdict_short.as_deref().unwrap_or("No indicators"),
    );
    for reason in &pk.reasons {
        ui.label(reason);
    }
    ui.collapsing("PE sections", |ui| {
        if pk.is_dotnet {
            ui.label(".NET");
        }
        field(
            ui,
            "Imports",
            &format!("{} functions, {} DLLs", pk.import_funcs, pk.import_dlls),
        );
        field(ui, "Exports", &pk.export_funcs.to_string());
        if pk.overlay_size > 0 {
            field(ui, "Overlay", &format_size(pk.overlay_size));
        }
        if let Some(entropy) = pk.overlay_entropy {
            field(ui, "Overlay entropy", &format!("{entropy:.2}"));
        }
        for s in &pk.sections {
            field(
                ui,
                &s.name,
                &format!(
                    "H {:.2}   {}{}   {} raw / {} virtual",
                    s.entropy,
                    if s.is_exec { "X" } else { "–" },
                    if s.is_write { "W" } else { "–" },
                    format_size(s.raw_size.into()),
                    format_size(s.virtual_size.into())
                ),
            );
        }
    });
}

fn file_details(ui: &mut Ui, e: &ScannedEntry) {
    field(ui, "Location", e.presence.label());
    if e.exists && !e.is_directory {
        field(ui, "File type", e.display_type_label());
        if e.presence == PresenceReason::OnDisk {
            field(ui, "Size", &format_size(e.file_size));
        }
        if let Some(time) = &e.modified_time {
            field(ui, "Modified", time);
        }
        if e.kind.is_any_mz() {
            field(ui, "Signature", status_style(e).0);
        }
    }
    field(ui, "Occurrences", &format_number(e.occurrences));
    for (name, value) in [
        ("Signer", &e.signer),
        ("Certificate SHA-1", &e.thumbprint_sha1),
        ("Last run · BAM", &e.bam_executed_time),
        ("Extension", &e.extension_mismatch),
        ("PE damage", &e.damaged_pe_detail),
        ("Unicode", &e.unicode_spoof),
        ("Raw path", &e.raw_as_written),
    ] {
        if let Some(text) = value {
            field(ui, name, text);
        }
    }
    if e.kind.is_any_mz() && e.file_size > crate::pe_sig::MAX_PACKING_FILE_SIZE {
        field(ui, "PE packing", "Not scanned · over 96 MiB");
    }
    if e.file_size > crate::pe_sig::MAX_SHA256_FILE_SIZE {
        field(ui, "SHA-256", "Not computed · over 128 MiB");
    } else if let Some(hash) = &e.sha256 {
        field(ui, "SHA-256", hash);
        ui.horizontal_wrapped(|ui| {
            if draw_small_mono_btn(ui, "Copy SHA-256").clicked() {
                copy_to_clipboard(hash);
            }
            if draw_small_mono_btn(ui, "VirusTotal ↗").clicked() {
                virus_total(hash);
            }
        });
    }
    if let Some(source) = &e.zone_origin {
        field(ui, "Download source", &source.display_summary());
    }
    for ads in &e.ads_streams {
        field(
            ui,
            "NTFS stream",
            &format!(
                "{}  {} {}",
                ads.name,
                format_size(ads.size),
                if ads.is_mz { "MZ" } else { "" }
            ),
        );
    }
    if e.yara_incomplete {
        field(
            ui,
            "YARA",
            "Incomplete · read error, timeout or target over 256 MiB",
        );
    }
    for rule in &e.yara_hits {
        field(ui, "YARA", rule);
    }
}

fn virus_total(hash: &str) {
    open_url_in_default_browser(&format!("https://www.virustotal.com/gui/file/{hash}"));
}

#[cfg(not(windows))]
fn open_location(_: &ScannedEntry) -> Result<(), String> {
    Err("Explorer is available on Windows".into())
}

#[cfg(windows)]
fn open_location(e: &ScannedEntry) -> Result<(), String> {
    let target = Path::new(&e.path);
    let dir = crate::file_io::system_windows_directory().ok_or("Windows directory unavailable")?;
    let mut command = std::process::Command::new(dir.join("explorer.exe"));
    if e.exists && target.exists() {
        command.arg(format!("/select,{}", e.path));
    } else {
        let parent = target
            .ancestors()
            .skip(1)
            .find(|p| p.is_absolute() && p.is_dir())
            .ok_or("No accessible parent folder")?;
        command.arg(parent);
    }
    command
        .spawn()
        .map(|_| ())
        .map_err(|error| error.to_string())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn path_header_drag_keeps_empty_space_and_resets_on_double_click() {
        let ctx = egui::Context::default();
        crate::configure_windows_fonts(&ctx);
        apply_dark_theme(&ctx);
        let mut app = PathsParserApp::new();
        app.entries.push(crate::scanner::test_entry(r"C:\a"));
        app.filtered_indices.push(0);
        let mut frame = |width, events| {
            let mut handle = egui::Pos2::ZERO;
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(width, 520.))),
                    events,
                    ..Default::default()
                },
                |ui| {
                    let rect = ui.available_rect_before_wrap();
                    handle = rect.min + vec2(columns(rect.width() - 14., app.path_width)[0].3, 18.);
                    app.table(ui);
                },
            );
            output.textures_delta.clear();
            handle
        };
        let pointer = |pos, pressed| egui::Event::PointerButton {
            pos,
            pressed,
            button: egui::PointerButton::Primary,
            modifiers: egui::Modifiers::NONE,
        };
        let start = frame(1120., vec![]);
        let end = start + vec2(210., 0.);
        frame(1120., vec![egui::Event::PointerMoved(start)]);
        frame(1120., vec![pointer(start, true)]);
        frame(1120., vec![egui::Event::PointerMoved(end)]);
        frame(1120., vec![pointer(end, false)]);
        assert_eq!(frame(1120., vec![]), end);
        assert!(frame(380., vec![]).x < end.x);
        assert_eq!(frame(1120., vec![]), end);
        for _ in 0..2 {
            frame(1120., vec![pointer(end, true)]);
            frame(1120., vec![pointer(end, false)]);
        }
        assert_eq!(frame(1120., vec![]), start);
        assert!(app.path_width.is_none());
    }

    #[test]
    fn path_fit_preserves_unicode_suffix_and_measured_width() {
        let ctx = egui::Context::default();
        crate::configure_windows_fonts(&ctx);
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            let p = ui.painter();
            let font = FontId::proportional(14.);
            for width in [110., 174., 250., 680.] {
                let name = "Приложение_длинное_имя_ЖЩШ_0987654321.dll";
                let text = fitted(p, name, &font, width, false);
                assert!(text.starts_with('П') && text.ends_with(".dll"));
                assert!(p.layout_no_wrap(text, font.clone(), TEXT_PRIMARY).size().x <= width);
                let dir = fitted(p, r"C:\Users\Алексей\Документы\Тест\", &font, width, true);
                assert!(dir.starts_with(r"C:\") && dir.ends_with('\\'));
                assert!(p.layout_no_wrap(dir, font.clone(), TEXT_PRIMARY).size().x <= width);
            }
        });
        output.textures_delta.clear();
    }

    #[test]
    fn divider_keeps_user_width_after_resize() {
        let ctx = egui::Context::default();
        crate::configure_windows_fonts(&ctx);
        apply_dark_theme(&ctx);
        let mut app = PathsParserApp::new();
        let mut frame = |width, events| {
            let mut actual = 0.0;
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(width, 720.0))),
                    events,
                    ..Default::default()
                },
                |ui| {
                    let bounds = ui.available_rect_before_wrap();
                    actual = bounds.right() - app.divider(ui, bounds);
                },
            );
            output.textures_delta.clear();
            actual
        };
        let wide = 1920.0;
        let initial = frame(wide, vec![]);
        let start = pos2(wide - initial, 150.0);
        let end = start - vec2(180.0, 0.0);
        let pointer = |pos, pressed| egui::Event::PointerButton {
            pos,
            pressed,
            button: egui::PointerButton::Primary,
            modifiers: egui::Modifiers::NONE,
        };
        frame(wide, vec![egui::Event::PointerMoved(start)]);
        frame(wide, vec![pointer(start, true)]);
        frame(wide, vec![egui::Event::PointerMoved(end)]);
        frame(wide, vec![pointer(end, false)]);
        let expanded = frame(wide, vec![]);
        assert!(expanded > initial + 150.0);
        assert!(frame(780.0, vec![]) < expanded);
        assert_eq!(frame(wide, vec![]), expanded);
    }

    #[test]
    fn report_escape_restores_the_files_workspace() {
        let ctx = egui::Context::default();
        crate::configure_windows_fonts(&ctx);
        apply_dark_theme(&ctx);
        let mut app = PathsParserApp::new();
        app.entries
            .push(crate::scanner::test_entry(r"C:\Cache\report.json"));
        app.search_query = "report".into();
        app.filtered_indices.push(0);
        app.path_width = Some(415.);
        app.selected_entry = Some(0);
        app.active_file_history = Some(Arc::new(FileUsnHistory {
            target_path: app.entries[0].path.clone(),
            window: app.usn_window,
            primary_file_ref: None,
            events: vec![],
            names_chain: vec![],
            folders_chain: vec![],
            elapsed_ms: 0,
            error: None,
        }));
        let mut report = UsnScanReport::empty(app.usn_window);
        report.drive_errors = vec!["Drive unavailable".into(); 12];
        app.usn_report = Some(report);
        let frame = |app: &mut PathsParserApp, events| {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(780., 520.))),
                    events,
                    ..Default::default()
                },
                |ui| app.draw_workspace(ui, &ctx),
            );
            out.textures_delta.clear();
        };
        frame(&mut app, vec![]);
        app.usn_view.open = true;
        frame(&mut app, vec![]);
        frame(
            &mut app,
            vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        frame(&mut app, vec![]);
        assert!(!app.usn_view.open);
        assert_eq!(app.selected_entry, Some(0));
        assert_eq!(app.search_query, "report");
        assert_eq!(app.path_width, Some(415.));
    }
    #[test]
    fn workspace_renders_while_resizing_and_filtering() {
        let ctx = egui::Context::default();
        crate::configure_windows_fonts(&ctx);
        apply_dark_theme(&ctx);
        let mut app = PathsParserApp::new();
        let frame = |app: &mut PathsParserApp, width, height| {
            let size = vec2(width, height);
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, size)),
                    ..Default::default()
                },
                |ui| app.draw_workspace(ui, &ctx),
            );
            output.textures_delta.clear();
        };
        frame(&mut app, 780., 520.);
        app.entries
            .push(crate::scanner::test_entry(r"C:\Cache\index"));
        app.recompute_counts();
        app.set_file_filter(FileFilter::Deleted);
        app.selected_entry = Some(0);
        app.active_file_history = Some(Arc::new(FileUsnHistory {
            target_path: app.entries[0].path.clone(),
            window: app.usn_window,
            primary_file_ref: None,
            events: vec![],
            names_chain: vec![],
            folders_chain: vec![],
            elapsed_ms: 0,
            error: None,
        }));
        for (w, h) in [
            (780., 520.),
            (1280., 720.),
            (1920., 1080.),
            (2560., 1440.),
            (780., 520.),
        ] {
            frame(&mut app, w, h);
            assert_eq!(app.selected_entry, Some(0));
        }
        app.set_file_filter(FileFilter::Signed);
        frame(&mut app, 780., 520.);
        assert!(app.selected_entry.is_none());
    }

    #[test]
    fn adaptive_columns_leave_space_for_paths() {
        for width in 342..=2560 {
            let layout = columns(width as f32, None);
            assert!(layout[0].3 >= 160.0);
            assert!(layout.iter().any(|c| c.0 == SortColumn::Usn));
            let last = layout.last().unwrap();
            assert_eq!(last.2 + last.3, width as f32);
        }
    }
}
