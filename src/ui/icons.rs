use eframe::egui::{Color32, CornerRadius, Painter, Pos2, Rect, Shape, Stroke, StrokeKind};

use crate::theme::{lerp_color, ThemePalette};

/// Crisp miniature retro Win95/XP beveled utility frame with 2x2 classic Windows mosaic.
pub fn paint_logo_mark(painter: &Painter, center: Pos2, palette: ThemePalette) {
    let rect = Rect::from_center_size(center, eframe::egui::vec2(26.0, 26.0));
    let r = CornerRadius::same(5);
    // Silver-gray beveled body matching desktop icon
    let frame_fill = Color32::from_rgb(206, 212, 222);
    let border_col = if palette.is_dark {
        Color32::from_rgb(38, 48, 68)
    } else {
        Color32::from_rgb(64, 74, 94)
    };
    painter.rect_filled(rect, r, frame_fill);

    // Classic XP blue titlebar strip across top
    let tb = Rect::from_min_max(rect.min, Pos2::new(rect.right(), rect.top() + 6.5));
    painter.rect_filled(
        tb,
        CornerRadius {
            nw: 5,
            ne: 5,
            sw: 0,
            se: 0,
        },
        Color32::from_rgb(24, 98, 218),
    );
    // Tiny close accent dot on titlebar right
    painter.rect_filled(
        Rect::from_min_size(
            Pos2::new(rect.right() - 5.8, rect.top() + 1.8),
            eframe::egui::vec2(3.2, 3.0),
        ),
        CornerRadius::same(1),
        Color32::from_rgb(228, 78, 56),
    );

    // Recessed dark tray + 2x2 classic Windows glossy mosaic
    let tray = Rect::from_min_max(
        Pos2::new(rect.left() + 3.0, rect.top() + 8.5),
        Pos2::new(rect.right() - 3.0, rect.bottom() - 3.0),
    );
    painter.rect_filled(tray, CornerRadius::same(2), Color32::from_rgb(24, 32, 46));
    let gap = 1.6_f32;
    let pad = 1.6_f32;
    let cw = (tray.width() - pad * 2.0 - gap) * 0.5;
    let ch = (tray.height() - pad * 2.0 - gap) * 0.5;
    let tiles = [
        (0.0, 0.0, Color32::from_rgb(235, 76, 52)),   // coral-red
        (1.0, 0.0, Color32::from_rgb(72, 182, 68)),   // emerald-green
        (0.0, 1.0, Color32::from_rgb(38, 128, 232)),  // XP cobalt-blue
        (1.0, 1.0, Color32::from_rgb(242, 180, 28)),  // golden-amber
    ];
    for (col_i, row_i, color) in tiles {
        let tr = Rect::from_min_size(
            Pos2::new(
                tray.left() + pad + col_i * (cw + gap),
                tray.top() + pad + row_i * (ch + gap),
            ),
            eframe::egui::vec2(cw, ch),
        );
        painter.rect_filled(tr, CornerRadius::same(1), color);
    }

    // Top-left retro bevel highlight & crisp outer stroke
    painter.rect_stroke(
        rect,
        r,
        Stroke::new(1.1_f32, border_col),
        StrokeKind::Inside,
    );
}

/// Crisp corner badge drawn on the top-right corner of icons for apps with leftover traces.
pub fn paint_leftover_corner_badge(
    painter: &Painter,
    anchor_top_right: Pos2,
    bg_cutout: Color32,
    accent: Color32,
) {
    let center = Pos2::new(anchor_top_right.x - 1.0, anchor_top_right.y + 1.0);
    painter.circle_filled(center, 5.6_f32, bg_cutout);
    painter.circle_filled(center, 4.4_f32, accent);
    let mark_col = Color32::from_rgb(255, 252, 245);
    painter.line_segment(
        [
            Pos2::new(center.x, center.y - 2.3),
            Pos2::new(center.x, center.y + 0.5),
        ],
        Stroke::new(1.4_f32, mark_col),
    );
    painter.circle_filled(Pos2::new(center.x, center.y + 2.2), 0.75_f32, mark_col);
}

/// Crisp vector broom/cleanup icon for sidebar tab and per-row quick-clean button.
pub fn paint_clean_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let s = size * 0.5;
    let stroke = Stroke::new(1.45_f32, color);

    // Handle (angled top-right down to center)
    painter.line_segment(
        [
            Pos2::new(center.x + s * 0.55, center.y - s * 0.72),
            Pos2::new(center.x - s * 0.05, center.y - s * 0.02),
        ],
        stroke,
    );

    // Broom head collar
    painter.line_segment(
        [
            Pos2::new(center.x - s * 0.42, center.y - s * 0.12),
            Pos2::new(center.x + s * 0.25, center.y + s * 0.24),
        ],
        Stroke::new(1.7_f32, color),
    );

    // Bristles (clean geometric fan)
    let pts = vec![
        Pos2::new(center.x - s * 0.40, center.y - s * 0.06),
        Pos2::new(center.x + s * 0.22, center.y + s * 0.28),
        Pos2::new(center.x - s * 0.14, center.y + s * 0.78),
        Pos2::new(center.x - s * 0.76, center.y + s * 0.44),
    ];
    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 34);
    painter.add(Shape::convex_polygon(pts, fill, Stroke::new(1.25_f32, color)));

    // Small sparkle dot top-left
    painter.circle_filled(
        Pos2::new(center.x - s * 0.48, center.y - s * 0.56),
        1.2_f32,
        color,
    );
}

/// Crisp vector folder outline icon.
pub fn paint_folder_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let w = size;
    let h = size * 0.76;
    let left = center.x - w * 0.5;
    let top = center.y - h * 0.5;
    let right = center.x + w * 0.5;
    let bottom = center.y + h * 0.5;

    let body = Rect::from_min_max(Pos2::new(left, top + h * 0.22), Pos2::new(right, bottom));
    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 28);
    painter.rect_filled(body, CornerRadius::same(2), fill);
    painter.rect_stroke(
        body,
        CornerRadius::same(2),
        Stroke::new(1.3_f32, color),
        StrokeKind::Inside,
    );

    let tab = Rect::from_min_max(
        Pos2::new(left, top),
        Pos2::new(left + w * 0.44, top + h * 0.30),
    );
    painter.rect_filled(tab, CornerRadius::same(2), color);
}

/// Crisp 2x2 rounded-squares icon for the Uninstall Apps sidebar tab.
pub fn paint_apps_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let cell = size * 0.36;
    let gap = size * 0.14;
    let offset = (cell + gap) * 0.5;
    let r = CornerRadius::same(2);
    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 30);
    let stroke = Stroke::new(1.3_f32, color);

    for (dx, dy) in [
        (-offset, -offset),
        (offset, -offset),
        (-offset, offset),
        (offset, offset),
    ] {
        let rect = Rect::from_center_size(
            Pos2::new(center.x + dx, center.y + dy),
            eframe::egui::vec2(cell, cell),
        );
        painter.rect_filled(rect, r, fill);
        painter.rect_stroke(rect, r, stroke, StrokeKind::Inside);
    }
}

/// Crisp circular storage pie-chart icon for the Disk Analyzer sidebar tab.
pub fn paint_disk_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let r = size * 0.44;
    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 26);
    painter.circle_filled(center, r, fill);
    painter.circle_stroke(center, r, Stroke::new(1.35_f32, color));

    // Pie slice wedge in top-right quadrant
    let mut pts = vec![center];
    let steps = 6usize;
    for i in 0..=steps {
        let ang = -std::f32::consts::FRAC_PI_2
            + (i as f32 / steps as f32) * (std::f32::consts::FRAC_PI_2 * 0.92);
        pts.push(Pos2::new(center.x + ang.cos() * r, center.y + ang.sin() * r));
    }
    let slice_fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 95);
    painter.add(Shape::convex_polygon(pts, slice_fill, Stroke::new(1.0_f32, color)));

    // Small platter hub dot
    painter.circle_filled(center, r * 0.22, color);
}

/// Crisp isometric cube / registry node icon for opening a key in Regedit.
pub fn paint_registry_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let r = size * 0.44;
    let top = Pos2::new(center.x, center.y - r);
    let tr = Pos2::new(center.x + r * 0.88, center.y - r * 0.45);
    let br = Pos2::new(center.x + r * 0.88, center.y + r * 0.45);
    let bot = Pos2::new(center.x, center.y + r);
    let bl = Pos2::new(center.x - r * 0.88, center.y + r * 0.45);
    let tl = Pos2::new(center.x - r * 0.88, center.y - r * 0.45);
    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 26);
    let stroke = Stroke::new(1.25_f32, color);

    painter.add(Shape::convex_polygon(vec![top, tr, br, bot, bl, tl], fill, stroke));
    painter.line_segment([tl, center], stroke);
    painter.line_segment([tr, center], stroke);
    painter.line_segment([center, bot], stroke);
}

/// Compact list icon (3 horizontal lines) for Standard view mode.
pub fn paint_view_standard_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let hw = size * 0.44;
    let dy = size * 0.30;
    let stroke = Stroke::new(1.55_f32, color);
    for row in [-1.0_f32, 0.0_f32, 1.0_f32] {
        let y = center.y + row * dy;
        painter.line_segment([Pos2::new(center.x - hw, y), Pos2::new(center.x + hw, y)], stroke);
    }
}

/// Detailed rows icon (2 card rows with icon boxes) for Large view mode.
pub fn paint_view_large_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let hw = size * 0.46;
    let box_sz = size * 0.32;
    let stroke = Stroke::new(1.4_f32, color);
    for dy in [-size * 0.24, size * 0.24] {
        let y = center.y + dy;
        let sq = Rect::from_center_size(
            Pos2::new(center.x - hw + box_sz * 0.5, y),
            eframe::egui::vec2(box_sz, box_sz),
        );
        painter.rect_stroke(sq, CornerRadius::same(1), stroke, StrokeKind::Inside);
        painter.line_segment(
            [
                Pos2::new(sq.right() + 2.5, y),
                Pos2::new(center.x + hw, y),
            ],
            stroke,
        );
    }
}

/// Grid icon (2x2 tiles) for Grid/Tiles view mode.
pub fn paint_view_grid_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let cell = size * 0.34;
    let gap = size * 0.16;
    let off = (cell + gap) * 0.5;
    let stroke = Stroke::new(1.3_f32, color);
    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 26);
    for (dx, dy) in [(-off, -off), (off, -off), (-off, off), (off, off)] {
        let r = Rect::from_center_size(
            Pos2::new(center.x + dx, center.y + dy),
            eframe::egui::vec2(cell, cell),
        );
        painter.rect_filled(r, CornerRadius::same(2), fill);
        painter.rect_stroke(r, CornerRadius::same(2), stroke, StrokeKind::Inside);
    }
}

/// Crisp vector magnifying glass search icon.
pub fn paint_search_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let r = size * 0.32;
    let lens_center = Pos2::new(center.x - size * 0.10, center.y - size * 0.10);
    painter.circle_stroke(lens_center, r, Stroke::new(1.5_f32, color));
    let start = Pos2::new(lens_center.x + r * 0.72, lens_center.y + r * 0.72);
    let end = Pos2::new(center.x + size * 0.44, center.y + size * 0.44);
    painter.line_segment([start, end], Stroke::new(1.7_f32, color));
}

/// Crisp vector gear icon for Settings.
pub fn paint_gear_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let outer_r = size * 0.38;
    let inner_r = size * 0.16;
    painter.circle_stroke(center, outer_r * 0.76, Stroke::new(1.5_f32, color));
    painter.circle_stroke(center, inner_r, Stroke::new(1.2_f32, color));
    for i in 0..8 {
        let angle = (i as f32) * std::f32::consts::FRAC_PI_4;
        let (sin, cos) = angle.sin_cos();
        let p1 = Pos2::new(center.x + cos * (outer_r * 0.78), center.y + sin * (outer_r * 0.78));
        let p2 = Pos2::new(center.x + cos * (outer_r * 1.15), center.y + sin * (outer_r * 1.15));
        painter.line_segment([p1, p2], Stroke::new(1.6_f32, color));
    }
}

/// Crisp vector circular refresh arrow icon.
pub fn paint_refresh_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let r = size * 0.38;
    let segments = 14usize;
    let start_angle = 0.45_f32;
    let end_angle = std::f32::consts::TAU - 0.55_f32;
    let stroke = Stroke::new(1.5_f32, color);
    let mut prev = Pos2::new(
        center.x + start_angle.cos() * r,
        center.y + start_angle.sin() * r,
    );
    for i in 1..=segments {
        let frac = i as f32 / segments as f32;
        let ang = start_angle + (end_angle - start_angle) * frac;
        let next = Pos2::new(center.x + ang.cos() * r, center.y + ang.sin() * r);
        painter.line_segment([prev, next], stroke);
        prev = next;
    }
    // Small arrowhead at end
    let tip = prev;
    painter.line_segment(
        [tip, Pos2::new(tip.x - 4.0, tip.y - 1.5)],
        stroke,
    );
    painter.line_segment(
        [tip, Pos2::new(tip.x - 0.5, tip.y - 4.5)],
        stroke,
    );
}

/// Crisp vector list/inspect icon for viewing detected registry entries.
pub fn paint_list_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let half_w = size * 0.44;
    let dy = size * 0.28;
    let stroke = Stroke::new(1.45_f32, color);
    for row in [-1.0_f32, 0.0_f32, 1.0_f32] {
        let y = center.y + row * dy;
        painter.circle_filled(Pos2::new(center.x - half_w + 1.0, y), 1.1_f32, color);
        painter.line_segment(
            [
                Pos2::new(center.x - half_w + 4.2, y),
                Pos2::new(center.x + half_w, y),
            ],
            stroke,
        );
    }
}

/// Crisp vector undo/restore arrow icon for registry backup rollback.
pub fn paint_undo_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let r = size * 0.36;
    let segments = 12usize;
    let start_angle = -std::f32::consts::FRAC_PI_2 - 0.65;
    let end_angle = std::f32::consts::FRAC_PI_2 + 0.55;
    let stroke = Stroke::new(1.5_f32, color);
    let mut prev = Pos2::new(
        center.x + start_angle.cos() * r,
        center.y + start_angle.sin() * r,
    );
    let tip = prev;
    for i in 1..=segments {
        let frac = i as f32 / segments as f32;
        let ang = start_angle + (end_angle - start_angle) * frac;
        let next = Pos2::new(center.x + ang.cos() * r, center.y + ang.sin() * r);
        painter.line_segment([prev, next], stroke);
        prev = next;
    }
    painter.line_segment([tip, Pos2::new(tip.x + 4.2, tip.y - 0.6)], stroke);
    painter.line_segment([tip, Pos2::new(tip.x + 0.6, tip.y - 4.2)], stroke);
}

/// Neat risk dot with subtle translucent halo (replaces triangles).
pub fn paint_risk_dot(painter: &Painter, center: Pos2, color: Color32) {
    let halo = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 44);
    painter.circle_filled(center, 6.0_f32, halo);
    painter.circle_filled(center, 3.5_f32, color);
}

/// Crisp stacked-cylinder database icon for the Cleanup Databases modal button.
pub fn paint_database_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let hw = size * 0.38;
    let hh = size * 0.42;
    let stroke = Stroke::new(1.35_f32, color);
    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 26);

    // Top oval cap (approximated as crisp rounded pill)
    let top_rect = Rect::from_min_max(
        Pos2::new(center.x - hw, center.y - hh),
        Pos2::new(center.x + hw, center.y - hh * 0.38),
    );
    painter.rect_filled(top_rect, CornerRadius::same(4), fill);
    painter.rect_stroke(top_rect, CornerRadius::same(4), stroke, StrokeKind::Inside);

    // Left and right vertical cylinder walls
    painter.line_segment(
        [
            Pos2::new(center.x - hw, center.y - hh * 0.68),
            Pos2::new(center.x - hw, center.y + hh * 0.78),
        ],
        stroke,
    );
    painter.line_segment(
        [
            Pos2::new(center.x + hw, center.y - hh * 0.68),
            Pos2::new(center.x + hw, center.y + hh * 0.78),
        ],
        stroke,
    );

    // Middle & bottom curved bands
    for y_off in [center.y + hh * 0.08, center.y + hh * 0.78] {
        painter.line_segment(
            [
                Pos2::new(center.x - hw, y_off),
                Pos2::new(center.x - hw * 0.45, y_off + 1.5),
            ],
            stroke,
        );
        painter.line_segment(
            [
                Pos2::new(center.x - hw * 0.45, y_off + 1.5),
                Pos2::new(center.x + hw * 0.45, y_off + 1.5),
            ],
            stroke,
        );
        painter.line_segment(
            [
                Pos2::new(center.x + hw * 0.45, y_off + 1.5),
                Pos2::new(center.x + hw, y_off),
            ],
            stroke,
        );
    }
}

/// Crisp collapse/expand chevron (`open` = down, closed = right).
pub fn paint_chevron(painter: &Painter, center: Pos2, open: bool, color: Color32) {
    let stroke = Stroke::new(1.5_f32, color);
    if open {
        let p1 = Pos2::new(center.x - 4.0, center.y - 1.8);
        let p2 = Pos2::new(center.x, center.y + 2.4);
        let p3 = Pos2::new(center.x + 4.0, center.y - 1.8);
        painter.line_segment([p1, p2], stroke);
        painter.line_segment([p2, p3], stroke);
    } else {
        let p1 = Pos2::new(center.x - 1.8, center.y - 4.0);
        let p2 = Pos2::new(center.x + 2.4, center.y);
        let p3 = Pos2::new(center.x - 1.8, center.y + 4.0);
        painter.line_segment([p1, p2], stroke);
        painter.line_segment([p2, p3], stroke);
    }
}

/// Sleek FluentCleaner-style capsule pill toggle switch (`on_t` and `hov_t` in `[0.0, 1.0]`).
pub fn paint_toggle_switch(
    painter: &Painter,
    rect: Rect,
    enabled: bool,
    on_t: f32,
    hov_t: f32,
    palette: ThemePalette,
) {
    let t = on_t.clamp(0.0, 1.0);
    let h = rect.height().max(12.0);
    let r = CornerRadius::same((h * 0.5).round() as u8);

    let off_track = if enabled {
        lerp_color(palette.bg_elevated, palette.bg_row_hover, hov_t * 0.7)
    } else {
        palette.bg_canvas
    };
    let on_track = if enabled {
        lerp_color(palette.accent, palette.accent_hover, hov_t * 0.35)
    } else {
        lerp_color(palette.bg_elevated, palette.accent, 0.45)
    };
    let track_fill = lerp_color(off_track, on_track, t);
    let stroke_col = lerp_color(
        if enabled {
            lerp_color(palette.border, palette.accent_hover, hov_t * 0.5)
        } else {
            palette.border_subtle
        },
        if enabled {
            palette.accent_hover
        } else {
            palette.border
        },
        t,
    );

    painter.rect_filled(rect, r, track_fill);
    painter.rect_stroke(rect, r, Stroke::new(1.0_f32, stroke_col), StrokeKind::Inside);

    let knob_r = h * 0.34;
    let pad_x = h * 0.5;
    let min_x = rect.left() + pad_x;
    let max_x = rect.right() - pad_x;
    let knob_cx = min_x + (max_x - min_x) * t;
    let knob_center = Pos2::new(knob_cx, rect.center().y);

    let knob_off = if enabled {
        lerp_color(palette.text_secondary, palette.text_primary, hov_t * 0.5)
    } else {
        palette.text_muted
    };
    let knob_on = palette.accent_fg();
    let knob_col = lerp_color(knob_off, knob_on, t);
    painter.circle_filled(knob_center, knob_r, knob_col);
}

/// Smooth rounded square checkbox with crisp white vector checkmark.
pub fn paint_checkbox(
    painter: &Painter,
    center: Pos2,
    checked: bool,
    enabled: bool,
    hover_t: f32,
    palette: ThemePalette,
) {
    paint_checkbox_colored(painter, center, checked, enabled, hover_t, palette, None);
}

/// Smooth rounded square checkbox allowing an optional custom accent color when checked.
pub fn paint_checkbox_colored(
    painter: &Painter,
    center: Pos2,
    checked: bool,
    enabled: bool,
    hover_t: f32,
    palette: ThemePalette,
    accent_override: Option<Color32>,
) {
    let rect = Rect::from_center_size(center, eframe::egui::vec2(18.0, 18.0));
    let radius = CornerRadius::same(5);

    if checked && enabled {
        let fill = if let Some(col) = accent_override {
            lerp_color(col, Color32::WHITE, hover_t * 0.14)
        } else {
            lerp_color(palette.accent, palette.accent_hover, hover_t * 0.5)
        };
        painter.rect_filled(rect, radius, fill);
        let p1 = Pos2::new(rect.left() + 4.5, rect.center().y + 0.5);
        let p2 = Pos2::new(rect.left() + 7.8, rect.bottom() - 4.8);
        let p3 = Pos2::new(rect.right() - 4.2, rect.top() + 5.0);
        let stroke = Stroke::new(2.0_f32, Color32::WHITE);
        painter.line_segment([p1, p2], stroke);
        painter.line_segment([p2, p3], stroke);
    } else {
        let base_border = if enabled {
            palette.border
        } else {
            Color32::from_rgba_unmultiplied(
                palette.border.r(),
                palette.border.g(),
                palette.border.b(),
                110,
            )
        };
        let border = if enabled {
            lerp_color(base_border, palette.accent_hover, hover_t)
        } else {
            base_border
        };
        let fill = if enabled {
            lerp_color(Color32::TRANSPARENT, palette.bg_elevated, hover_t)
        } else {
            Color32::TRANSPARENT
        };
        painter.rect_filled(rect, radius, fill);
        painter.rect_stroke(rect, radius, Stroke::new(1.4_f32, border), StrokeKind::Inside);
    }
}

/// Minimal vector trash-can icon used for deleting downloaded databases.
pub fn paint_trash_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let s = size * 0.44;
    let stroke = Stroke::new(1.35_f32, color);
    // Lid bar
    painter.line_segment(
        [
            Pos2::new(center.x - s * 1.05, center.y - s * 0.62),
            Pos2::new(center.x + s * 1.05, center.y - s * 0.62),
        ],
        stroke,
    );
    // Lid handle
    painter.line_segment(
        [
            Pos2::new(center.x - s * 0.36, center.y - s * 0.96),
            Pos2::new(center.x + s * 0.36, center.y - s * 0.96),
        ],
        stroke,
    );
    painter.line_segment(
        [
            Pos2::new(center.x - s * 0.36, center.y - s * 0.96),
            Pos2::new(center.x - s * 0.36, center.y - s * 0.62),
        ],
        stroke,
    );
    painter.line_segment(
        [
            Pos2::new(center.x + s * 0.36, center.y - s * 0.96),
            Pos2::new(center.x + s * 0.36, center.y - s * 0.62),
        ],
        stroke,
    );
    // Body trapezoid
    let body = Rect::from_min_max(
        Pos2::new(center.x - s * 0.72, center.y - s * 0.42),
        Pos2::new(center.x + s * 0.72, center.y + s * 0.95),
    );
    painter.rect_stroke(body, CornerRadius::same(2), stroke, StrokeKind::Inside);
    // Inner slats
    let slat = Stroke::new(1.1_f32, color);
    painter.line_segment(
        [
            Pos2::new(center.x - s * 0.25, center.y - s * 0.10),
            Pos2::new(center.x - s * 0.25, center.y + s * 0.62),
        ],
        slat,
    );
    painter.line_segment(
        [
            Pos2::new(center.x + s * 0.25, center.y - s * 0.10),
            Pos2::new(center.x + s * 0.25, center.y + s * 0.62),
        ],
        slat,
    );
}
