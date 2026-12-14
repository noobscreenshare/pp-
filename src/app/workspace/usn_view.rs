use super::*;

#[derive(Default)]
pub(in crate::app) struct UsnView {
    pub(in crate::app) open: bool,
    pub(in crate::app) cancelled: bool,
    query: String,
    pub(super) kind: Option<ReplaceType>,
    unresolved: bool,
    visible: Vec<usize>,
    selected: Option<usize>,
    occurrence: usize,
    indexed: bool,
    counts: [usize; 5],
}

impl UsnView {
    pub(in crate::app) fn clear_results(&mut self) {
        self.indexed = false;
        self.selected = None;
        self.visible.clear();
        self.counts = [0; 5];
        self.cancelled = false;
    }

    fn first_match(f: &ReplacementFinding, q: &str) -> Option<usize> {
        std::iter::once(f).chain(&f.earlier).position(|event| {
            q.is_empty()
                || event
                    .full_path_lower
                    .as_deref()
                    .unwrap_or(&event.file_name_lower)
                    .contains(q)
                || [&event.event_path, &event.source_folder]
                    .into_iter()
                    .flatten()
                    .any(|path| path.to_lowercase().contains(q))
                || event
                    .rename_origin
                    .as_ref()
                    .is_some_and(|(_, name)| name.to_lowercase().contains(q))
        })
    }

    fn filter(&mut self, report: &UsnScanReport) {
        let q = self.query.trim().to_lowercase();
        self.visible.clear();
        self.counts = [0; 5];
        for (i, f) in report.findings.iter().enumerate() {
            if self.unresolved && f.full_path.is_some() {
                continue;
            }
            let Some(occurrence) = Self::first_match(f, &q) else {
                continue;
            };
            let col = match f.replace_type {
                ReplaceType::Explorer => 0,
                ReplaceType::Copy => 1,
                ReplaceType::Type => 2,
                ReplaceType::Delete => 3,
                ReplaceType::Build => 4,
            };
            self.counts[col] += 1;
            if self.kind.is_none_or(|k| k == f.replace_type) {
                if self.visible.is_empty() {
                    self.occurrence = occurrence;
                }
                self.visible.push(i);
            }
        }
        self.selected = self.visible.first().copied();
        self.indexed = true;
    }

    fn filters(&mut self, ui: &mut Ui, report: &UsnScanReport) -> bool {
        let mut reset = !self.indexed;
        ui.horizontal_wrapped(|ui| {
            let compact = ui.available_width() < 920.;
            ui.spacing_mut().item_spacing = vec2(if compact { 6. } else { 12. }, 5.);
            let search = ui.add_sized(
                [
                    if ui.available_width() > 920. {
                        300.
                    } else {
                        172.
                    },
                    29.,
                ],
                egui::TextEdit::singleline(&mut self.query)
                    .hint_text(if compact {
                        "Search paths"
                    } else {
                        "Search path or source folder"
                    })
                    .margin(Margin::symmetric(10, 6)),
            );
            if ui.input_mut(|input| input.consume_key(egui::Modifiers::COMMAND, egui::Key::F)) {
                search.request_focus();
            }
            reset |= search.changed();
            reset |= ui
                .checkbox(
                    &mut self.unresolved,
                    if compact {
                        "Unresolved"
                    } else {
                        "Unresolved only"
                    },
                )
                .on_hover_text("Only events whose parent folder could not be resolved. A matching name alone cannot identify the original path.")
                .changed();
            if reset {
                self.filter(report);
            }
            for (kind, label, count) in [
                (None, "All", self.counts.iter().sum()),
                (Some(ReplaceType::Explorer), "Move", self.counts[0]),
                (Some(ReplaceType::Copy), "Copy", self.counts[1]),
                (Some(ReplaceType::Type), "Type", self.counts[2]),
                (Some(ReplaceType::Delete), "Delete", self.counts[3]),
                (Some(ReplaceType::Build), "Build", self.counts[4]),
            ] {
                let active = self.kind == kind;
                let text = RichText::new(format!("{label}   {}", format_number(count)))
                    .color(if active { TEXT_PRIMARY } else { TEXT_SECONDARY });
                let response = ui.selectable_label(active, text);
                if response.clicked() && !active {
                    self.kind = kind;
                    self.filter(report);
                    reset = true;
                }
                if let Some(k) = kind {
                    response.on_hover_text(k.explanation());
                }
            }
        });
        reset
    }

    fn results(
        &mut self,
        ui: &mut Ui,
        report: &UsnScanReport,
        reset: bool,
        entries: &[ScannedEntry],
        source: &HashMap<String, usize>,
    ) {
        if self.visible.is_empty() {
            let msg = if !report.findings.is_empty() {
                "No events match these filters"
            } else if report.drive_errors.is_empty() {
                "No matching events in this period"
            } else {
                "No matching events on the drives read. Check coverage below."
            };
            ui.centered_and_justified(|ui| {
                ui.label(msg);
            });
            return;
        }
        let bounds = ui.available_rect_before_wrap();
        let inspector = (bounds.width() * 0.38).clamp(354., 630.);
        let divider = bounds.right() - inspector;
        let mut list = ui.new_child(UiBuilder::new().id_salt("report-list").max_rect(
            Rect::from_min_max(bounds.min, pos2(divider, bounds.bottom())),
        ));
        list.set_clip_rect(list.max_rect());
        list.spacing_mut().item_spacing.y = 0.;
        let wide = list.available_width() >= 645.;
        let width = list.available_width() - 10.;
        let (header, _) = list.allocate_exact_size(vec2(width, 35.), Sense::hover());
        let path_w = if wide { width - 303. } else { width };
        let heads = if wide {
            vec![
                ("Path", 0.),
                ("Pattern", path_w),
                ("Count", path_w + 83.),
                ("Last event ↓", path_w + 147.),
            ]
        } else {
            vec![("Events", 0.)]
        };
        for (text, x) in heads {
            list.painter().text(
                header.left_center() + vec2(x + 14., 0.),
                Align2::LEFT_CENTER,
                text,
                bold(12.),
                TEXT_SECONDARY,
            );
        }
        list.painter().hline(
            header.x_range(),
            header.bottom(),
            Stroke::new(1., BORDER_SUBTLE),
        );
        let height = if wide { 36. } else { 55. };
        let mut scroll = ScrollArea::vertical()
            .id_salt("events")
            .auto_shrink([false, false]);
        if reset {
            scroll = scroll.vertical_scroll_offset(0.);
        }
        scroll.show_rows(&mut list, height, self.visible.len(), |ui, range| {
            for row in range {
                let i = self.visible[row];
                let f = &report.findings[i];
                let (rect, res) = ui.allocate_exact_size(vec2(width, height), Sense::click());
                if res.clicked() {
                    self.selected = Some(i);
                    self.occurrence =
                        Self::first_match(f, &self.query.trim().to_lowercase()).unwrap_or_default();
                }
                let selected = self.selected == Some(i);
                let p = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
                let t = ui
                    .ctx()
                    .animate_bool_responsive(ui.scope_id().with(("event-hover", i)), res.hovered());
                let bg = if selected {
                    BG_ROW_SELECTED
                } else {
                    lerp_color(BG_CANVAS, BG_ROW_HOVER, t)
                };
                p.rect_filled(rect, 0, bg);
                if selected {
                    p.vline(
                        rect.left() + 2.,
                        rect.y_range(),
                        Stroke::new(3., TEXT_PRIMARY),
                    );
                }
                p.hline(
                    rect.x_range(),
                    rect.bottom(),
                    Stroke::new(1., BORDER_ROW_LINE),
                );
                let path = f.full_path.as_deref().unwrap_or(&f.file_name);
                let color = match f.replace_type {
                    ReplaceType::Build => TEXT_SECONDARY,
                    ReplaceType::Delete => TAG_WARN_FG,
                    _ => ORANGE,
                };
                let mut path_rect = cell(rect, 0., path_w).shrink2(vec2(14., 0.));
                if wide {
                    for (left, text, fg) in [
                        (path_w, f.replace_type.as_str().to_string(), color),
                        (
                            path_w + 83.,
                            format_number(f.occurrence_count),
                            TEXT_SECONDARY,
                        ),
                        (path_w + 147., f.timestamp_str.clone(), TEXT_SECONDARY),
                    ] {
                        p.text(
                            rect.left_center() + vec2(left + 14., 0.),
                            Align2::LEFT_CENTER,
                            text,
                            FontId::proportional(12.5),
                            fg,
                        );
                    }
                } else {
                    path_rect.min.y += 19.;
                    p.text(
                        rect.min + vec2(14., 6.),
                        Align2::LEFT_TOP,
                        format!("{}   ×{}", f.replace_type.as_str(), f.occurrence_count),
                        bold(12.),
                        color,
                    );
                    p.text(
                        rect.right_top() + vec2(-10., 6.),
                        Align2::RIGHT_TOP,
                        &f.timestamp_str,
                        FontId::proportional(12.),
                        TEXT_SECONDARY,
                    );
                }
                paint_path(&p, path_rect, path, 13.);
                res.on_hover_cursor(CursorIcon::PointingHand)
                    .on_hover_text(path);
            }
        });
        let panel = Rect::from_min_max(pos2(divider, bounds.top()), bounds.max);
        ui.painter().rect_filled(panel, 0, BG_SURFACE);
        ui.painter()
            .vline(divider, bounds.y_range(), Stroke::new(1., BORDER_SUBTLE));
        if let Some(i) = self.selected {
            let mut right = ui.new_child(
                UiBuilder::new()
                    .id_salt("report-detail")
                    .max_rect(panel.shrink2(vec2(16., 12.))),
            );
            right.set_clip_rect(panel);
            let group = &report.findings[i];
            if !group.earlier.is_empty() {
                right.horizontal(|ui| {
                    let pos = &mut self.occurrence;
                    if ui
                        .add_enabled(*pos > 0, egui::Button::new("Newer"))
                        .clicked()
                    {
                        *pos -= 1;
                    }
                    ui.label(format!("{} / {}", *pos + 1, group.occurrence_count));
                    if ui
                        .add_enabled(*pos < group.earlier.len(), egui::Button::new("Older"))
                        .clicked()
                    {
                        *pos += 1;
                    }
                });
                right.separator();
            }
            let f = self
                .occurrence
                .checked_sub(1)
                .and_then(|i| group.earlier.get(i))
                .unwrap_or(group);
            let mut scroll = ScrollArea::vertical()
                .id_salt(("evidence", i, f.usn))
                .auto_shrink([false, false]);
            if reset {
                scroll = scroll.vertical_scroll_offset(0.);
            }
            let unavailable = f
                .full_path_lower
                .as_ref()
                .and_then(|path| source.get(path))
                .and_then(|&idx| entries.get(idx))
                .is_some_and(|e| !e.exists);
            scroll.show(&mut right, |ui| event_details(ui, f, unavailable));
        }
    }
}

fn event_details(ui: &mut Ui, f: &ReplacementFinding, unavailable: bool) {
    ui.horizontal_wrapped(|ui| {
        ui.label(
            RichText::new(match f.replace_type {
                ReplaceType::Explorer => "Move & replace",
                ReplaceType::Build => "Likely build update",
                ReplaceType::Copy => "Copy pattern",
                ReplaceType::Type => "Type pattern",
                ReplaceType::Delete => "File deleted",
            })
            .font(bold(17.))
            .color(TEXT_PRIMARY),
        );
        if ui.small_button("Copy event").clicked() {
            copy_to_clipboard(&f.format_event());
        }
    });
    ui.add(
        egui::Label::new(RichText::new(f.replace_type.explanation()).color(TEXT_SECONDARY)).wrap(),
    );
    if unavailable && f.replace_type.needs_review() {
        ui.colored_label(
            TAG_WARN_FG,
            "File unavailable. Ordinary writes can also match. USN cannot verify past contents or identify the application.",
        );
    }
    ui.add_space(4.);
    ui.separator();
    if let Some(path) = &f.full_path {
        if let Some(original) = &f.event_path {
            field(ui, "Event path", original);
            field(ui, "Current path", path);
        } else {
            field(ui, "Path", path);
        }
    } else {
        field(ui, "File", &f.file_name);
        ui.colored_label(
            TAG_WARN_FG,
            format!("Drive {}:   ·   Parent path unresolved", f.drive),
        );
    }
    if let Some(path) = &f.source_folder {
        field(ui, "Source folder", path);
    }
    field(ui, "Event time", &f.timestamp_str);
    if let Some(old) = f.before_file_ref.filter(|&old| old != f.after_file_ref) {
        field(ui, "Previous ID", &format!("0x{old:X}"));
    }
    field(ui, "File ID", &format!("0x{:X}", f.after_file_ref));
    field(ui, "Parent ID", &format!("0x{:X}", f.parent_ref));
    if let Some(id) = f.source_parent_ref {
        field(ui, "Source parent", &format!("0x{id:X}"));
    }
    ui.separator();
    ui.label(
        RichText::new("Journal records")
            .font(bold(14.))
            .color(TEXT_PRIMARY),
    );
    for (i, step) in f.steps.iter().enumerate() {
        if i > 0 {
            ui.separator();
        }
        let reason = crate::usn_replace::format_reason_flags(step.reason);
        ui.add(egui::Label::new(RichText::new(reason).font(bold(13.)).color(TEXT_PRIMARY)).wrap());
        ui.add(
            egui::Label::new(format!(
                "{}   ·   {}",
                crate::usn_replace::format_filetime(step.timestamp_ft),
                f.step_name(step)
            ))
            .wrap(),
        );
        ui.add(
            egui::Label::new(
                RichText::new(format!(
                    "USN {}   ·   ID 0x{:X}   ·   Parent 0x{:X}",
                    step.usn, step.file_ref, step.parent_ref
                ))
                .color(TEXT_MUTED)
                .size(12.),
            )
            .wrap(),
        );
    }
}

impl PathsParserApp {
    pub(super) fn usn_page(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let mut reset = false;
        if !ctx.egui_wants_keyboard_input()
            && ctx.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
        {
            self.usn_view.open = false;
        }
        egui::Panel::top("usn-actions")
            .frame(
                Frame::NONE
                    .fill(BG_HEADER)
                    .inner_margin(Margin::symmetric(16, 9)),
            )
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing = vec2(12., 6.);
                ui.horizontal_wrapped(|ui| {
                    if draw_animated_button(ui, "back", "←  Files", false, true)
                        .on_hover_text("Back to files   Esc")
                        .clicked()
                    {
                        self.usn_view.open = false;
                    }
                    ui.label(
                        RichText::new(if ui.available_width() < 760. {
                            "USN"
                        } else {
                            "USN replacements"
                        })
                        .font(bold(15.))
                        .color(TEXT_PRIMARY),
                    );
                    ui.separator();
                    let mut period = self.usn_window;
                    egui::ComboBox::from_id_salt("report_period")
                        .selected_text(period.label())
                        .width(112.)
                        .show_ui(ui, |ui| {
                            for w in [UsnTimeWindow::SinceBoot, UsnTimeWindow::FullJournal] {
                                ui.selectable_value(&mut period, w, w.label());
                            }
                        });
                    self.set_usn_window(period, ctx);
                    self.usn_options(ui, ctx);
                    if self.usn_scanning {
                        if draw_animated_button(ui, "cancel-usn", "Stop", true, true).clicked() {
                            self.usn_cancel.store(true, Ordering::Relaxed);
                        }
                    } else {
                        if draw_animated_button(
                            ui,
                            "refresh-usn",
                            "Rescan",
                            true,
                            !self.path_scanning,
                        )
                        .clicked()
                        {
                            self.start_usn_scan(ctx);
                        }
                        if draw_animated_button(
                            ui,
                            "export-usn",
                            "Export all…",
                            false,
                            self.usn_report.is_some(),
                        )
                        .clicked()
                        {
                            self.export_replaces_txt(ReplaceFilter::All);
                        }
                    }
                });
                if !self.usn_scanning
                    && let Some(report) = &self.usn_report
                {
                    reset = self.usn_view.filters(ui, report);
                }
            });
        egui::Panel::bottom("usn-summary")
            .frame(Frame::NONE.fill(BG_HEADER).inner_margin(Margin::symmetric(16, 6)))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if self.usn_view.cancelled {
                        ui.colored_label(TAG_WARN_FG, if self.usn_report.is_some() {
                            "Cancelled · showing previous scan"
                        } else {
                            "Cancelled"
                        });
                    }
                    if self.usn_scanning {
                        ui.label(self.usn_window.label());
                    } else if let Some(report) = &self.usn_report {
                        let n = self.usn_view.counts;
                        ui.label(format!("{} to review", format_number(n[0]+n[1]+n[2])))
                            .on_hover_text("Move, Copy and Type after path filters. These patterns alone do not prove cheating.");
                        ui.colored_label(TEXT_SECONDARY, format!(
                            "{} shown   ·   {} journal records   ·   {} ms",
                            format_number(self.usn_view.visible.len()),
                            format_number(report.total_usn_records),
                            report.elapsed_ms,
                        ));
                        if !report.drive_errors.is_empty() {
                            let label = format!("Partial coverage  ·  {} issues", report.drive_errors.len());
                            ui.menu_button(RichText::new(label).color(TAG_WARN_FG), |ui| {
                                ui.set_width(320.);
                                ScrollArea::vertical().max_height(200.).show(ui,|ui|{
                                    for err in &report.drive_errors { ui.label(err); }
                                });
                            });
                        }
                        if !report.drives_scanned.is_empty() {
                            let drives = report.drives_scanned.iter().map(|d|format!("{d}:")).collect::<Vec<_>>().join("  ");
                            ui.colored_label(TEXT_MUTED,format!("Read   {drives}"));
                        }
                    }
                });
            });
        egui::CentralPanel::default()
            .frame(Frame::NONE.fill(BG_CANVAS))
            .show(ui, |ui| {
                if self.usn_scanning {
                    ui.centered_and_justified(|ui| {
                        ui.label(format!(
                            "Reading USN journal   ·   {}",
                            self.usn_window.label()
                        ));
                    });
                } else if let Some(report) = &self.usn_report {
                    self.usn_view
                        .results(ui, report, reset, &self.entries, &self.seen_paths_lower);
                } else {
                    ui.centered_and_justified(|ui| {
                        ui.label(&self.status_message);
                    });
                }
            });
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn report_filters_paths_sources_and_unresolved_events() {
        let mut r = UsnScanReport::empty(UsnTimeWindow::SinceBoot);
        let sample = ReplacementFinding {
            drive: 'C',
            file_name: "Тест.dll".into(),
            file_name_lower: "тест.dll".into(),
            parent_ref: 9,
            event_path: None,
            full_path: Some(r"C:\Folder\Тест.dll".into()),
            full_path_lower: Some(r"c:\folder\тест.dll".into()),
            replace_type: ReplaceType::Explorer,
            timestamp_ft: 0,
            timestamp_str: String::new(),
            usn: 3,
            occurrence_count: 1,
            earlier: Vec::new(),
            before_file_ref: Some(1),
            after_file_ref: 2,
            source_parent_ref: Some(7),
            source_folder: Some(r"C:\Загрузки".into()),
            steps: vec![],
            rename_origin: None,
        };
        r.findings.push(sample.clone());
        r.findings[0].earlier.push(ReplacementFinding {
            event_path: Some(r"C:\Previous\Example.dll".into()),
            ..sample.clone()
        });
        r.findings[0].occurrence_count = 2;
        r.findings.push(ReplacementFinding {
            full_path: None,
            full_path_lower: None,
            source_folder: None,
            replace_type: ReplaceType::Delete,
            ..sample
        });
        let mut v = UsnView::default();
        v.filter(&r);
        assert_eq!(v.visible, [0, 1]);
        v.query = "ЗАГРУЗКИ".into();
        v.filter(&r);
        assert_eq!(v.visible, [0]);
        v.query = "ТЕСТ".into();
        v.filter(&r);
        assert_eq!(v.visible, [0, 1]);
        v.query = "previous".into();
        v.filter(&r);
        assert_eq!(v.occurrence, 1);
        assert_eq!(v.visible, [0]);
        v.query.clear();
        v.unresolved = true;
        v.filter(&r);
        assert_eq!(v.selected, Some(1));
        v.kind = Some(ReplaceType::Type);
        v.filter(&r);
        assert_eq!(v.selected, None);
        assert_eq!(v.counts, [0, 0, 0, 1, 0]);
        v.clear_results();
        assert!(!v.indexed && v.visible.is_empty());
    }
}
