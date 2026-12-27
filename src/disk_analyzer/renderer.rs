use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;

use crate::config::MapColorScheme;
use crate::disk_analyzer::model::{
    hsv_to_rgb, map_theme_style, MapMode, ScanSnapshot, SizeMode, NO_NODE,
};
use crate::i18n::{format_size_unit, tr, Language, SizeUnit};

#[derive(Debug, Clone)]
pub struct RenderRequest {
    pub generation: u64,
    pub snapshot: Arc<ScanSnapshot>,
    pub root_node: u32,
    pub width: u32,
    pub height: u32,
    pub dpi_scale: f32,
    pub mode: MapMode,
    pub size_mode: SizeMode,
    pub is_dark: bool,
    pub bg_rgb: [u8; 3],
    pub filter_query: String,
    pub filter_ext: Option<u16>,
    pub show_labels: bool,
    pub show_free_space: bool,
    pub size_unit: SizeUnit,
    pub lang: Language,
    pub color_scheme: MapColorScheme,
}

#[derive(Debug, Clone)]
pub struct HitRect {
    pub rect: [f32; 4],      // exact interactive hit region (header strip for open folders; full tile otherwise)
    pub full_rect: [f32; 4], // full visual bounding box to outline on hover/select (entire folder box for headers!)
    pub node_id: u32,
    #[allow(dead_code)]
    pub is_dir: bool,
    pub is_dir_header: bool,
    pub is_dir_body: bool,
    pub is_free_space: bool,
    pub dimmed: bool,
    pub depth: u8,
    pub label: Option<String>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct HitArc {
    pub r_in: f32,
    pub r_out: f32,
    pub a0: f32,
    pub a1: f32,
    pub node_id: u32,
    pub is_dir: bool,
    pub dimmed: bool,
    pub depth: u8,
    pub color: [u8; 3],
    pub label: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RenderOutput {
    pub generation: u64,
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
    pub hit_rects: Vec<HitRect>,
    pub hit_arcs: Vec<HitArc>,
    pub sunburst_center: [f32; 2],
    pub sunburst_inner_r: f32,
}

impl RenderOutput {
    pub fn hit_test(&self, px: f32, py: f32) -> Option<u32> {
        if !self.hit_arcs.is_empty() {
            let dx = px - self.sunburst_center[0];
            let dy = py - self.sunburst_center[1];
            let r = (dx * dx + dy * dy).sqrt();
            let mut ang = dy.atan2(dx);
            if ang < 0.0 {
                ang += std::f32::consts::TAU;
            }
            // Check outer/deeper rings first
            for arc in self.hit_arcs.iter().rev() {
                if r >= arc.r_in && r <= arc.r_out && ang >= arc.a0 && ang <= arc.a1 {
                    return Some(arc.node_id);
                }
            }
            return None;
        }

        // 3-tier hit priority so gaps/edges never form dead zones:
        // Tier 2: dedicated folder header strip (deepest wins)
        // Tier 1: file / leaf tile (deepest wins)
        // Tier 0: folder body fallback (deepest wins)
        let tier_of = |hr: &HitRect| -> u8 {
            if hr.is_dir_header {
                2
            } else if !hr.is_dir_body {
                1
            } else {
                0
            }
        };
        let mut best: Option<(&HitRect, u8)> = None;
        for hr in &self.hit_rects {
            if hr.is_free_space {
                continue;
            }
            if px >= hr.rect[0] && px <= hr.rect[2] && py >= hr.rect[1] && py <= hr.rect[3] {
                let t = tier_of(hr);
                let replace = match best {
                    None => true,
                    Some((b, bt)) => (t, hr.depth) >= (bt, b.depth),
                };
                if replace {
                    best = Some((hr, t));
                }
            }
        }
        best.map(|(b, _)| b.node_id)
    }

    pub fn hit_free_space(&self, px: f32, py: f32) -> bool {
        self.hit_rects.iter().any(|hr| {
            hr.is_free_space
                && px >= hr.rect[0]
                && px <= hr.rect[2]
                && py >= hr.rect[1]
                && py <= hr.rect[3]
        })
    }

    pub fn rect_for_node(&self, node_id: u32) -> Option<[f32; 4]> {
        let mut fallback = None;
        for r in &self.hit_rects {
            if r.is_free_space || r.node_id != node_id {
                continue;
            }
            if !r.is_dir_body {
                return Some(r.full_rect);
            }
            if fallback.is_none() {
                fallback = Some(r.full_rect);
            }
        }
        fallback
    }

    pub fn arc_for_node(&self, node_id: u32) -> Option<&HitArc> {
        self.hit_arcs.iter().find(|a| a.node_id == node_id)
    }
}

pub struct MapRendererHandle {
    tx: Sender<RenderRequest>,
    rx: Receiver<RenderOutput>,
}

impl MapRendererHandle {
    pub fn spawn(on_done: impl Fn() + Send + 'static) -> Self {
        let (req_tx, req_rx) = mpsc::channel::<RenderRequest>();
        let (out_tx, out_rx) = mpsc::channel::<RenderOutput>();

        thread::Builder::new()
            .name("trix-map-renderer".into())
            .spawn(move || {
                while let Ok(mut latest) = req_rx.recv() {
                    // Drain stale intermediate resize/hover requests so only the newest renders!
                    while let Ok(newer) = req_rx.try_recv() {
                        latest = newer;
                    }
                    let output = render_map(&latest);
                    let _ = out_tx.send(output);
                    on_done();
                }
            })
            .expect("spawn map renderer thread");

        Self {
            tx: req_tx,
            rx: out_rx,
        }
    }

    pub fn request(&self, req: RenderRequest) {
        let _ = self.tx.send(req);
    }

    pub fn try_recv_latest(&self) -> Option<RenderOutput> {
        let mut latest = None;
        while let Ok(out) = self.rx.try_recv() {
            latest = Some(out);
        }
        latest
    }
}

fn node_matches_filter(
    snap: &ScanSnapshot,
    node_id: u32,
    q_lower: &str,
    filter_ext: Option<u16>,
) -> bool {
    let Some(node) = snap.nodes.get(node_id as usize) else {
        return false;
    };
    let name_ok = if q_lower.is_empty() {
        true
    } else {
        snap.node_name(node_id).to_lowercase().contains(q_lower)
    };
    let ext_ok = match filter_ext {
        None => true,
        Some(eid) => !node.is_dir() && node.ext_id == eid,
    };
    name_ok && ext_ok
}

fn dir_contains_match(
    snap: &ScanSnapshot,
    node_id: u32,
    q_lower: &str,
    filter_ext: Option<u16>,
    depth_budget: u8,
) -> bool {
    if q_lower.is_empty() && filter_ext.is_none() {
        return true;
    }
    if node_matches_filter(snap, node_id, q_lower, filter_ext) && filter_ext.is_none() {
        return true;
    }
    if depth_budget == 0 {
        return false;
    }
    let Some(n) = snap.nodes.get(node_id as usize) else {
        return false;
    };
    if !n.is_dir() {
        return node_matches_filter(snap, node_id, q_lower, filter_ext);
    }
    for &cid in snap.node_children(node_id).iter().take(64) {
        if dir_contains_match(snap, cid, q_lower, filter_ext, depth_budget - 1) {
            return true;
        }
    }
    false
}

fn apply_dim(rgb: [u8; 3], bg: [u8; 3], dimmed: bool) -> [u8; 3] {
    if !dimmed {
        return rgb;
    }
    // Desaturate and blend toward background so matching items pop dramatically!
    let lum = (rgb[0] as f32 * 0.299 + rgb[1] as f32 * 0.587 + rgb[2] as f32 * 0.114) * 0.45;
    [
        (lum * 0.45 + bg[0] as f32 * 0.55).round().clamp(0.0, 255.0) as u8,
        (lum * 0.45 + bg[1] as f32 * 0.55).round().clamp(0.0, 255.0) as u8,
        (lum * 0.45 + bg[2] as f32 * 0.55).round().clamp(0.0, 255.0) as u8,
    ]
}

#[inline]
fn blend_px(rgba: &mut [u8], w: usize, x: i32, y: i32, rgb: [u8; 3], alpha: f32) {
    if x < 0 || y < 0 {
        return;
    }
    let xu = x as usize;
    let yu = y as usize;
    if xu >= w {
        return;
    }
    let idx = (yu * w + xu) * 4;
    if idx + 3 >= rgba.len() {
        return;
    }
    let a = alpha.clamp(0.0, 1.0);
    let inv = 1.0 - a;
    rgba[idx] = (rgba[idx] as f32 * inv + rgb[0] as f32 * a).round() as u8;
    rgba[idx + 1] = (rgba[idx + 1] as f32 * inv + rgb[1] as f32 * a).round() as u8;
    rgba[idx + 2] = (rgba[idx + 2] as f32 * inv + rgb[2] as f32 * a).round() as u8;
    rgba[idx + 3] = 255;
}

/// Squarified treemap partitioning inside `(x, y, w, h)` for sorted descending `(node_id, weight)`.
fn squarify(
    items: &[(u32, f64)],
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    out: &mut Vec<(u32, [f32; 4])>,
) {
    if items.is_empty() || w < 0.8 || h < 0.8 {
        return;
    }
    let total: f64 = items.iter().map(|(_, wt)| *wt).sum();
    if total <= 0.0 {
        return;
    }

    let area = (w as f64) * (h as f64);
    let mut scaled: Vec<(u32, f64)> = items
        .iter()
        .filter(|(_, wt)| *wt > 0.0)
        .map(|&(id, wt)| (id, wt * area / total))
        .collect();
    if scaled.is_empty() {
        return;
    }

    let mut rx = x;
    let mut ry = y;
    let mut rw = w;
    let mut rh = h;
    let mut row: Vec<(u32, f64)> = Vec::new();

    let worst = |r: &[(u32, f64)], side: f64| -> f64 {
        if r.is_empty() || side <= 0.0 {
            return f64::INFINITY;
        }
        let s: f64 = r.iter().map(|x| x.1).sum();
        let s2 = s * s;
        let side2 = side * side;
        let mut wmax = 0.0_f64;
        let mut wmin = f64::INFINITY;
        for &(_, a) in r {
            if a > wmax {
                wmax = a;
            }
            if a < wmin {
                wmin = a;
            }
        }
        if wmin <= 0.0 || s2 <= 0.0 {
            return f64::INFINITY;
        }
        (side2 * wmax / s2).max(s2 / (side2 * wmin))
    };

    let layout_row =
        |r: &[(u32, f64)], rx: &mut f32, ry: &mut f32, rw: &mut f32, rh: &mut f32, out: &mut Vec<(u32, [f32; 4])>| {
            let s: f64 = r.iter().map(|x| x.1).sum();
            if s <= 0.0 || *rw <= 0.0 || *rh <= 0.0 {
                return;
            }
            if *rw >= *rh {
                let col_w = ((s / *rh as f64) as f32).clamp(0.0, *rw);
                let mut cy = *ry;
                let end_y = *ry + *rh;
                for (idx, &(id, a)) in r.iter().enumerate() {
                    let is_last = idx + 1 == r.len();
                    let ch = if is_last {
                        (end_y - cy).max(0.0)
                    } else if col_w > 0.0 {
                        (a as f32 / col_w).min(end_y - cy).max(0.0)
                    } else {
                        0.0
                    };
                    if ch >= 0.8 && col_w >= 0.8 {
                        out.push((id, [*rx, cy, *rx + col_w, cy + ch]));
                    }
                    cy += ch;
                }
                *rx += col_w;
                *rw = (*rw - col_w).max(0.0);
            } else {
                let row_h = ((s / *rw as f64) as f32).clamp(0.0, *rh);
                let mut cx = *rx;
                let end_x = *rx + *rw;
                for (idx, &(id, a)) in r.iter().enumerate() {
                    let is_last = idx + 1 == r.len();
                    let cw = if is_last {
                        (end_x - cx).max(0.0)
                    } else if row_h > 0.0 {
                        (a as f32 / row_h).min(end_x - cx).max(0.0)
                    } else {
                        0.0
                    };
                    if cw >= 0.8 && row_h >= 0.8 {
                        out.push((id, [cx, *ry, cx + cw, *ry + row_h]));
                    }
                    cx += cw;
                }
                *ry += row_h;
                *rh = (*rh - row_h).max(0.0);
            }
        };

    let mut i = 0usize;
    while i < scaled.len() {
        let side = (rw.min(rh)) as f64;
        if side <= 0.4 {
            break;
        }
        let next = scaled[i];
        if row.is_empty() {
            row.push(next);
            i += 1;
            continue;
        }
        let cur_worst = worst(&row, side);
        row.push(next);
        let new_worst = worst(&row, side);
        if new_worst <= cur_worst {
            i += 1;
        } else {
            row.pop();
            layout_row(&row, &mut rx, &mut ry, &mut rw, &mut rh, out);
            row.clear();
        }
    }
    if !row.is_empty() {
        layout_row(&row, &mut rx, &mut ry, &mut rw, &mut rh, out);
    }
    let _ = scaled.clear();
}

#[derive(Clone, Copy)]
struct CushionSurface {
    ax: f64,
    bx: f64,
    ay: f64,
    by: f64,
}

impl CushionSurface {
    const fn flat() -> Self {
        Self {
            ax: 0.0,
            bx: 0.0,
            ay: 0.0,
            by: 0.0,
        }
    }

    fn scale(&mut self, factor: f64) {
        self.ax *= factor;
        self.bx *= factor;
        self.ay *= factor;
        self.by *= factor;
    }

    fn add_ridge(&mut self, rect: [f32; 4], height: f64) {
        let x1 = rect[0] as f64;
        let x2 = rect[2] as f64;
        let y1 = rect[1] as f64;
        let y2 = rect[3] as f64;
        let w = x2 - x1;
        let h = y2 - y1;
        if w > 1.0 {
            let coeff = 4.0 * height / w;
            self.ax -= coeff;
            self.bx += coeff * (x1 + x2);
        }
        if h > 1.0 {
            let coeff = 4.0 * height / h;
            self.ay -= coeff;
            self.by += coeff * (y1 + y2);
        }
    }
}

fn fill_rounded_card(
    rgba: &mut [u8],
    img_w: usize,
    img_h: usize,
    rect: [f32; 4],
    radius: f32,
    base_rgb: [u8; 3],
    is_dir_header: bool,
    is_dark: bool,
) {
    let x0 = (rect[0].floor() as i32).max(0);
    let y0 = (rect[1].floor() as i32).max(0);
    let x1 = (rect[2].ceil() as i32).min(img_w as i32);
    let y1 = (rect[3].ceil() as i32).min(img_h as i32);
    let rw = rect[2] - rect[0];
    let rh = rect[3] - rect[1];
    if x1 <= x0 || y1 <= y0 || rw < 1.0 || rh < 1.0 {
        return;
    }
    let rad = radius.min(rw * 0.4).min(rh * 0.4).max(0.0);
    let h_inv = 1.0 / rh.max(1.0);

    for py in y0..y1 {
        let fy = py as f32 + 0.5;
        let grad_t = ((fy - rect[1]) * h_inv).clamp(0.0, 1.0);
        let mul = if is_dir_header {
            0.52 - grad_t * 0.08
        } else if is_dark {
            1.02 - grad_t * 0.24
        } else {
            1.06 - grad_t * 0.16
        };
        let row_rgb = [
            (base_rgb[0] as f32 * mul).round().clamp(0.0, 255.0) as u8,
            (base_rgb[1] as f32 * mul).round().clamp(0.0, 255.0) as u8,
            (base_rgb[2] as f32 * mul).round().clamp(0.0, 255.0) as u8,
        ];
        for px in x0..x1 {
            let fx = px as f32 + 0.5;
            let mut cov = 1.0_f32;
            if rad > 0.5 {
                let dx = if fx < rect[0] + rad {
                    (rect[0] + rad) - fx
                } else if fx > rect[2] - rad {
                    fx - (rect[2] - rad)
                } else {
                    0.0
                };
                let dy = if fy < rect[1] + rad {
                    (rect[1] + rad) - fy
                } else if fy > rect[3] - rad {
                    fy - (rect[3] - rad)
                } else {
                    0.0
                };
                if dx > 0.0 && dy > 0.0 {
                    let dist = (dx * dx + dy * dy).sqrt();
                    cov = (rad + 0.5 - dist).clamp(0.0, 1.0);
                }
            }
            if cov > 0.01 {
                blend_px(rgba, img_w, px, py, row_rgb, cov);
            }
        }
    }
}

fn fill_micro_tile(
    rgba: &mut [u8],
    img_w: usize,
    x0: i32,
    y0: i32,
    x1: i32,
    y1: i32,
    base_rgb: [u8; 3],
) {
    let w_px = x1 - x0;
    let h_px = y1 - y0;
    let edge_rgb = [
        (base_rgb[0] as f32 * 0.94).round().clamp(0.0, 255.0) as u8,
        (base_rgb[1] as f32 * 0.94).round().clamp(0.0, 255.0) as u8,
        (base_rgb[2] as f32 * 0.94).round().clamp(0.0, 255.0) as u8,
    ];
    for py in y0..y1 {
        let y_trail = h_px >= 2 && py == y1 - 1;
        for px in x0..x1 {
            let x_trail = w_px >= 2 && px == x1 - 1;
            let rgb = if x_trail || y_trail { edge_rgb } else { base_rgb };
            blend_px(rgba, img_w, px, py, rgb, 1.0);
        }
    }
}

fn fill_cushion_rect(
    rgba: &mut [u8],
    img_w: usize,
    img_h: usize,
    rect: [f32; 4],
    surf: CushionSurface,
    base_rgb: [u8; 3],
) {
    let x0 = (rect[0].floor() as i32).max(0);
    let y0 = (rect[1].floor() as i32).max(0);
    let x1 = (rect[2].ceil() as i32).min(img_w as i32);
    let y1 = (rect[3].ceil() as i32).min(img_h as i32);
    let w_px = x1 - x0;
    let h_px = y1 - y0;
    if w_px <= 0 || h_px <= 0 {
        return;
    }
    if w_px <= 2 || h_px <= 2 {
        fill_micro_tile(rgba, img_w, x0, y0, x1, y1, base_rgb);
        return;
    }

    // WizTree-authentic overhead slightly top-left pillow lighting (no black diagonal half!)
    const LX: f64 = -0.09;
    const LY: f64 = -0.09;
    const LZ: f64 = 0.992;
    const IA: f64 = 0.38;
    const IS: f64 = 0.76;
    let draw_crease = w_px >= 4 && h_px >= 4;
    let crease_rgb = [
        (base_rgb[0] as f32 * 0.50) as u8,
        (base_rgb[1] as f32 * 0.50) as u8,
        (base_rgb[2] as f32 * 0.50) as u8,
    ];

    for py in y0..y1 {
        let fy = py as f64 + 0.5;
        let is_bot = draw_crease && py == y1 - 1;
        let ny = -(2.0 * surf.ay * fy + surf.by);
        for px in x0..x1 {
            if is_bot || (draw_crease && px == x1 - 1) {
                blend_px(rgba, img_w, px, py, crease_rgb, 1.0);
                continue;
            }
            let fx = px as f64 + 0.5;
            let nx = -(2.0 * surf.ax * fx + surf.bx);
            let inv_len = 1.0 / (nx * nx + ny * ny + 1.0).sqrt();
            let cosa = (nx * LX + ny * LY + LZ) * inv_len;
            let c = cosa.max(0.0);
            let spec = c.powi(4) * 0.08;
            let shade = (IA + IS * c + spec).clamp(0.46, 1.22) as f32;
            let rgb = [
                (base_rgb[0] as f32 * shade).round().clamp(0.0, 255.0) as u8,
                (base_rgb[1] as f32 * shade).round().clamp(0.0, 255.0) as u8,
                (base_rgb[2] as f32 * shade).round().clamp(0.0, 255.0) as u8,
            ];
            blend_px(rgba, img_w, px, py, rgb, 1.0);
        }
    }
}

fn fill_solid_rect(
    rgba: &mut [u8],
    img_w: usize,
    img_h: usize,
    rect: [f32; 4],
    rgb: [u8; 3],
) {
    let x0 = (rect[0].floor() as i32).max(0);
    let y0 = (rect[1].floor() as i32).max(0);
    let x1 = (rect[2].ceil() as i32).min(img_w as i32);
    let y1 = (rect[3].ceil() as i32).min(img_h as i32);
    if x1 <= x0 || y1 <= y0 {
        return;
    }
    for py in y0..y1 {
        let row_start = (py as usize) * img_w * 4;
        for px in x0..x1 {
            let idx = row_start + (px as usize) * 4;
            if idx + 3 < rgba.len() {
                rgba[idx] = rgb[0];
                rgba[idx + 1] = rgb[1];
                rgba[idx + 2] = rgb[2];
                rgba[idx + 3] = 255;
            }
        }
    }
}

fn shift_brightness(rgb: [u8; 3], delta: i16) -> [u8; 3] {
    [
        (rgb[0] as i16 + delta).clamp(0, 255) as u8,
        (rgb[1] as i16 + delta).clamp(0, 255) as u8,
        (rgb[2] as i16 + delta).clamp(0, 255) as u8,
    ]
}

/// CyberNeon shader: crisp diagonal glass sheen gradient + luminous top/left rim.
fn fill_neon_glass_rect(
    rgba: &mut [u8],
    img_w: usize,
    img_h: usize,
    rect: [f32; 4],
    base_rgb: [u8; 3],
) {
    let x0 = (rect[0].floor() as i32).max(0);
    let y0 = (rect[1].floor() as i32).max(0);
    let x1 = (rect[2].ceil() as i32).min(img_w as i32);
    let y1 = (rect[3].ceil() as i32).min(img_h as i32);
    let rw = (rect[2] - rect[0]).max(1.0);
    let rh = (rect[3] - rect[1]).max(1.0);
    let w_px = x1 - x0;
    let h_px = y1 - y0;
    if w_px <= 0 || h_px <= 0 {
        return;
    }
    if w_px <= 2 || h_px <= 2 {
        fill_micro_tile(rgba, img_w, x0, y0, x1, y1, base_rgb);
        return;
    }
    let rim = [
        (base_rgb[0] as f32 * 0.72 + 255.0 * 0.28).clamp(0.0, 255.0) as u8,
        (base_rgb[1] as f32 * 0.72 + 255.0 * 0.28).clamp(0.0, 255.0) as u8,
        (base_rgb[2] as f32 * 0.72 + 255.0 * 0.28).clamp(0.0, 255.0) as u8,
    ];
    for py in y0..y1 {
        let ty = ((py as f32 + 0.5 - rect[1]) / rh).clamp(0.0, 1.0);
        for px in x0..x1 {
            let tx = ((px as f32 + 0.5 - rect[0]) / rw).clamp(0.0, 1.0);
            let is_top_left = py == y0 || px == x0;
            let is_bot_right = py == y1 - 1 || px == x1 - 1;
            let rgb = if is_top_left {
                rim
            } else if is_bot_right {
                [
                    (base_rgb[0] as f32 * 0.36) as u8,
                    (base_rgb[1] as f32 * 0.36) as u8,
                    (base_rgb[2] as f32 * 0.36) as u8,
                ]
            } else {
                let diag = (tx * 0.52 + ty * 0.48).clamp(0.0, 1.0);
                let specular = if (tx + ty) < 0.48 { 0.14 } else { 0.0 };
                let mul = (1.06 - diag * 0.52 + specular).clamp(0.42, 1.18);
                [
                    (base_rgb[0] as f32 * mul).round().clamp(0.0, 255.0) as u8,
                    (base_rgb[1] as f32 * mul).round().clamp(0.0, 255.0) as u8,
                    (base_rgb[2] as f32 * mul).round().clamp(0.0, 255.0) as u8,
                ]
            };
            blend_px(rgba, img_w, px, py, rgb, 1.0);
        }
    }
}

/// SoftFlat shader: gentle matte vertical gradient with zero harsh specular glare.
fn fill_soft_matte_rect(
    rgba: &mut [u8],
    img_w: usize,
    img_h: usize,
    rect: [f32; 4],
    base_rgb: [u8; 3],
) {
    let x0 = (rect[0].floor() as i32).max(0);
    let y0 = (rect[1].floor() as i32).max(0);
    let x1 = (rect[2].ceil() as i32).min(img_w as i32);
    let y1 = (rect[3].ceil() as i32).min(img_h as i32);
    let rh = (rect[3] - rect[1]).max(1.0);
    let w_px = x1 - x0;
    let h_px = y1 - y0;
    if w_px <= 0 || h_px <= 0 {
        return;
    }
    if w_px <= 2 || h_px <= 2 {
        fill_micro_tile(rgba, img_w, x0, y0, x1, y1, base_rgb);
        return;
    }
    for py in y0..y1 {
        let ty = ((py as f32 + 0.5 - rect[1]) / rh).clamp(0.0, 1.0);
        let mul = if py == y1 - 1 {
            0.78
        } else {
            1.02 - ty * 0.16
        };
        let row_rgb = [
            (base_rgb[0] as f32 * mul).round().clamp(0.0, 255.0) as u8,
            (base_rgb[1] as f32 * mul).round().clamp(0.0, 255.0) as u8,
            (base_rgb[2] as f32 * mul).round().clamp(0.0, 255.0) as u8,
        ];
        for px in x0..x1 {
            blend_px(rgba, img_w, px, py, row_rgb, 1.0);
        }
    }
}

/// SunsetMetal shader: top-center radial metallic spotlight + crisp 1px 3D bevel.
fn fill_metallic_bevel_rect(
    rgba: &mut [u8],
    img_w: usize,
    img_h: usize,
    rect: [f32; 4],
    base_rgb: [u8; 3],
) {
    let x0 = (rect[0].floor() as i32).max(0);
    let y0 = (rect[1].floor() as i32).max(0);
    let x1 = (rect[2].ceil() as i32).min(img_w as i32);
    let y1 = (rect[3].ceil() as i32).min(img_h as i32);
    let rw = (rect[2] - rect[0]).max(1.0);
    let rh = (rect[3] - rect[1]).max(1.0);
    let w_px = x1 - x0;
    let h_px = y1 - y0;
    if w_px <= 0 || h_px <= 0 {
        return;
    }
    if w_px <= 2 || h_px <= 2 {
        fill_micro_tile(rgba, img_w, x0, y0, x1, y1, base_rgb);
        return;
    }
    let hi = [
        (base_rgb[0] as f32 * 0.60 + 255.0 * 0.40).clamp(0.0, 255.0) as u8,
        (base_rgb[1] as f32 * 0.60 + 245.0 * 0.40).clamp(0.0, 255.0) as u8,
        (base_rgb[2] as f32 * 0.60 + 225.0 * 0.40).clamp(0.0, 255.0) as u8,
    ];
    let lo = [
        (base_rgb[0] as f32 * 0.30) as u8,
        (base_rgb[1] as f32 * 0.30) as u8,
        (base_rgb[2] as f32 * 0.30) as u8,
    ];
    for py in y0..y1 {
        let ty = ((py as f32 + 0.5 - rect[1]) / rh).clamp(0.0, 1.0);
        for px in x0..x1 {
            let tx = ((px as f32 + 0.5 - rect[0]) / rw).clamp(0.0, 1.0);
            let rgb = if py == y0 || px == x0 {
                hi
            } else if py == y1 - 1 || px == x1 - 1 {
                lo
            } else {
                let dx = tx - 0.36;
                let dy = ty - 0.24;
                let dist = (dx * dx + dy * dy).sqrt();
                let spot = (1.0 - dist * 1.15).clamp(0.0, 1.0);
                let sheen = 0.56 + spot * 0.58;
                [
                    (base_rgb[0] as f32 * sheen).round().clamp(0.0, 255.0) as u8,
                    (base_rgb[1] as f32 * sheen).round().clamp(0.0, 255.0) as u8,
                    (base_rgb[2] as f32 * sheen).round().clamp(0.0, 255.0) as u8,
                ]
            };
            blend_px(rgba, img_w, px, py, rgb, 1.0);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn fill_themed_tile(
    rgba: &mut [u8],
    img_w: usize,
    img_h: usize,
    rect: [f32; 4],
    surf: CushionSurface,
    base_rgb: [u8; 3],
    scheme: MapColorScheme,
    is_dark: bool,
    rounded_rad: Option<f32>,
) {
    if let Some(rad) = rounded_rad {
        if scheme == MapColorScheme::SoftFlat {
            fill_rounded_card(rgba, img_w, img_h, rect, rad, base_rgb, false, is_dark);
            return;
        }
    }
    match scheme {
        MapColorScheme::ClassicWiz => {
            if let Some(rad) = rounded_rad {
                fill_rounded_card(rgba, img_w, img_h, rect, rad, base_rgb, false, is_dark);
            } else {
                fill_cushion_rect(rgba, img_w, img_h, rect, surf, base_rgb);
            }
        }
        MapColorScheme::CyberNeon => fill_neon_glass_rect(rgba, img_w, img_h, rect, base_rgb),
        MapColorScheme::SoftFlat => fill_soft_matte_rect(rgba, img_w, img_h, rect, base_rgb),
        MapColorScheme::SunsetMetal => fill_metallic_bevel_rect(rgba, img_w, img_h, rect, base_rgb),
    }
}

fn fill_striped_free_space(
    rgba: &mut [u8],
    img_w: usize,
    img_h: usize,
    rect: [f32; 4],
    is_dark: bool,
) {
    let x0 = (rect[0].floor() as i32).max(0);
    let y0 = (rect[1].floor() as i32).max(0);
    let x1 = (rect[2].ceil() as i32).min(img_w as i32);
    let y1 = (rect[3].ceil() as i32).min(img_h as i32);
    if x1 <= x0 || y1 <= y0 {
        return;
    }
    let bg = if is_dark { [26, 36, 46] } else { [208, 220, 232] };
    let stripe = if is_dark { [42, 58, 74] } else { [184, 200, 216] };
    let border = if is_dark { [62, 84, 106] } else { [138, 158, 180] };
    for py in y0..y1 {
        for px in x0..x1 {
            let is_border = px == x0 || py == y0 || px == x1 - 1 || py == y1 - 1;
            let c = if is_border {
                border
            } else if ((px + py).rem_euclid(12)) < 5 {
                stripe
            } else {
                bg
            };
            blend_px(rgba, img_w, px, py, c, 1.0);
        }
    }
}

fn stroke_rect_1px(
    rgba: &mut [u8],
    img_w: usize,
    img_h: usize,
    rect: [f32; 4],
    rgb: [u8; 3],
    alpha: f32,
) {
    let x0 = (rect[0].floor() as i32).max(0);
    let y0 = (rect[1].floor() as i32).max(0);
    let x1 = (rect[2].ceil() as i32 - 1).min(img_w as i32 - 1);
    let y1 = (rect[3].ceil() as i32 - 1).min(img_h as i32 - 1);
    if x1 <= x0 || y1 <= y0 {
        return;
    }
    for px in x0..=x1 {
        blend_px(rgba, img_w, px, y0, rgb, alpha);
        blend_px(rgba, img_w, px, y1, rgb, alpha);
    }
    for py in y0..=y1 {
        blend_px(rgba, img_w, x0, py, rgb, alpha);
        blend_px(rgba, img_w, x1, py, rgb, alpha);
    }
}

fn format_tile_label(
    name: &str,
    bytes: u64,
    size_unit: SizeUnit,
    lang: Language,
    show_labels: bool,
    w: f32,
    h: f32,
    min_w: f32,
    min_h: f32,
) -> Option<String> {
    if !show_labels || w < min_w || h < min_h {
        return None;
    }
    let sz_s = format_size_unit(bytes, size_unit, lang);
    if w >= 92.0 {
        Some(format!("{name} ({sz_s})"))
    } else {
        Some(name.to_string())
    }
}

fn format_folder_hdr_label(
    name: &str,
    bytes: u64,
    size_unit: SizeUnit,
    lang: Language,
    show_labels: bool,
) -> Option<String> {
    if !show_labels {
        return None;
    }
    let sz_s = format_size_unit(bytes, size_unit, lang);
    let clean = name.trim_end_matches('\\');
    Some(format!("{clean}\\ ({sz_s})"))
}

#[allow(clippy::too_many_arguments)]
fn layout_and_paint_modern(
    req: &RenderRequest,
    rgba: &mut [u8],
    hits: &mut Vec<HitRect>,
    node_id: u32,
    rect: [f32; 4],
    depth: u8,
    q_lower: &str,
    filter_active: bool,
) {
    let w = rect[2] - rect[0];
    let h = rect[3] - rect[1];
    if w < 1.0 || h < 1.0 || depth > 10 {
        return;
    }
    let dpi = req.dpi_scale.clamp(1.0, 2.5);
    let snap = &req.snapshot;
    let style = map_theme_style(req.color_scheme, req.is_dark);
    let gap = if style.gap_px > 0.0 {
        (style.gap_px * dpi).round().max(1.0)
    } else {
        0.0
    };
    let half_gap = gap * 0.5;
    let include_free = depth == 0
        && req.show_free_space
        && req.root_node == 0
        && snap.volume_free_bytes > 0;
    let mut total_est = snap.node_size(node_id, req.size_mode) as f64;
    if include_free {
        total_est += snap.volume_free_bytes as f64;
    }
    let area = (w as f64) * (h as f64);

    let children = snap.node_children(node_id);
    let mut items: Vec<(u32, f64)> = Vec::with_capacity(children.len().min(800) + 1);
    for &cid in children.iter().take(800) {
        let sz = snap.node_size(cid, req.size_mode);
        if sz == 0 {
            continue;
        }
        if total_est > 0.0 && ((sz as f64) / total_est) * area < 0.8 && items.len() >= 16 {
            continue;
        }
        items.push((cid, sz as f64));
    }
    if include_free {
        items.push((NO_NODE, snap.volume_free_bytes as f64));
    }
    if items.is_empty() {
        return;
    }
    items.sort_unstable_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

    let mut placed = Vec::with_capacity(items.len());
    squarify(&items, rect[0], rect[1], w, h, &mut placed);

    let rad = if depth == 0 {
        3.5 * dpi
    } else if depth <= 2 {
        2.0 * dpi
    } else {
        1.0 * dpi
    };
    let hdr_h = (15.0 * dpi).round();
    for (cid, raw_r) in placed {
        let rw = raw_r[2] - raw_r[0];
        let rh = raw_r[3] - raw_r[1];
        if rw < 1.0 || rh < 1.0 {
            continue;
        }
        let vis_r = if gap > 0.0 && rw >= 5.0 && rh >= 5.0 {
            [
                raw_r[0] + half_gap,
                raw_r[1] + half_gap,
                raw_r[2] - half_gap,
                raw_r[3] - half_gap,
            ]
        } else {
            raw_r
        };
        if cid == NO_NODE {
            fill_striped_free_space(rgba, req.width as usize, req.height as usize, vis_r, req.is_dark);
            let label = format_tile_label(
                tr(req.lang, "Свободное место", "Free space"),
                snap.volume_free_bytes,
                req.size_unit,
                req.lang,
                req.show_labels,
                rw,
                rh,
                56.0 * dpi,
                20.0 * dpi,
            );
            hits.push(HitRect {
                rect: raw_r,
                full_rect: raw_r,
                node_id: NO_NODE,
                is_dir: false,
                is_dir_header: false,
                is_dir_body: false,
                is_free_space: true,
                dimmed: false,
                depth,
                label,
            });
            continue;
        }

        let is_dir = snap.nodes.get(cid as usize).is_some_and(|n| n.is_dir());
        let has_children = is_dir && !snap.node_children(cid).is_empty();
        let dimmed = filter_active && !dir_contains_match(snap, cid, q_lower, req.filter_ext, 4);
        let base = apply_dim(snap.node_color(cid), req.bg_rgb, dimmed);
        let sz = snap.node_size(cid, req.size_mode);

        let show_hdr = has_children && depth < 7 && rw >= 48.0 * dpi && rh >= 32.0 * dpi;
        let show_children = has_children && depth < 10 && rw >= 4.0 && rh >= 4.0;
        if show_hdr {
            let hdr_rgb = shift_brightness(
                style.header_bg_rgb,
                if req.is_dark { (depth as i16) * 4 } else { -(depth as i16) * 4 },
            );
            let hdr_rect = [raw_r[0], raw_r[1], raw_r[2], raw_r[1] + hdr_h];
            fill_solid_rect(rgba, req.width as usize, req.height as usize, hdr_rect, hdr_rgb);
            hits.push(HitRect {
                rect: hdr_rect,
                full_rect: raw_r,
                node_id: cid,
                is_dir: true,
                is_dir_header: true,
                is_dir_body: false,
                is_free_space: false,
                dimmed,
                depth,
                label: format_folder_hdr_label(
                    snap.node_name(cid),
                    sz,
                    req.size_unit,
                    req.lang,
                    req.show_labels,
                ),
            });
            hits.push(HitRect {
                rect: raw_r,
                full_rect: raw_r,
                node_id: cid,
                is_dir: true,
                is_dir_header: false,
                is_dir_body: true,
                is_free_space: false,
                dimmed,
                depth,
                label: None,
            });
            let sub = [raw_r[0], raw_r[1] + hdr_h, raw_r[2], raw_r[3]];
            layout_and_paint_modern(req, rgba, hits, cid, sub, depth + 1, q_lower, filter_active);
            if depth <= 1 {
                let border_alpha = if depth == 0 { 0.72 } else { 0.45 };
                stroke_rect_1px(rgba, req.width as usize, req.height as usize, raw_r, style.border_rgb, border_alpha);
            }
        } else if show_children {
            hits.push(HitRect {
                rect: raw_r,
                full_rect: raw_r,
                node_id: cid,
                is_dir: true,
                is_dir_header: false,
                is_dir_body: true,
                is_free_space: false,
                dimmed,
                depth,
                label: None,
            });
            layout_and_paint_modern(req, rgba, hits, cid, raw_r, depth + 1, q_lower, filter_active);
        } else {
            fill_themed_tile(
                rgba,
                req.width as usize,
                req.height as usize,
                vis_r,
                CushionSurface::flat(),
                base,
                req.color_scheme,
                req.is_dark,
                Some(rad),
            );
            let label = format_tile_label(
                snap.node_name(cid),
                sz,
                req.size_unit,
                req.lang,
                req.show_labels,
                rw,
                rh,
                56.0 * dpi,
                20.0 * dpi,
            );
            hits.push(HitRect {
                rect: raw_r,
                full_rect: raw_r,
                node_id: cid,
                is_dir,
                is_dir_header: false,
                is_dir_body: false,
                is_free_space: false,
                dimmed,
                depth,
                label,
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn layout_and_paint_classic(
    req: &RenderRequest,
    rgba: &mut [u8],
    hits: &mut Vec<HitRect>,
    node_id: u32,
    rect: [f32; 4],
    surf: CushionSurface,
    height: f64,
    depth: u8,
    q_lower: &str,
    filter_active: bool,
) {
    let w = rect[2] - rect[0];
    let h = rect[3] - rect[1];
    if w < 0.8 || h < 0.8 || depth > 16 {
        return;
    }
    let dpi = req.dpi_scale.clamp(1.0, 2.5);
    let snap = &req.snapshot;
    let style = map_theme_style(req.color_scheme, req.is_dark);
    let gap = if style.gap_px > 0.0 {
        (style.gap_px * dpi).round().max(1.0)
    } else {
        0.0
    };
    let half_gap = gap * 0.5;
    let include_free = depth == 0
        && req.show_free_space
        && req.root_node == 0
        && snap.volume_free_bytes > 0;
    let mut total_est = snap.node_size(node_id, req.size_mode) as f64;
    if include_free {
        total_est += snap.volume_free_bytes as f64;
    }
    let area = (w as f64) * (h as f64);

    let children = snap.node_children(node_id);
    let mut items: Vec<(u32, f64)> = Vec::with_capacity(children.len().min(1500) + 1);
    for &cid in children.iter().take(1500) {
        let sz = snap.node_size(cid, req.size_mode);
        if sz == 0 {
            continue;
        }
        if total_est > 0.0 && ((sz as f64) / total_est) * area < 0.45 && items.len() >= 16 {
            continue;
        }
        items.push((cid, sz as f64));
    }
    if include_free {
        items.push((NO_NODE, snap.volume_free_bytes as f64));
    }
    if items.is_empty() {
        return;
    }
    items.sort_unstable_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

    let mut placed = Vec::with_capacity(items.len());
    squarify(&items, rect[0], rect[1], w, h, &mut placed);

    let hdr_h = (13.0 * dpi).round();
    for (cid, raw_r) in placed {
        let rw = raw_r[2] - raw_r[0];
        let rh = raw_r[3] - raw_r[1];
        if rw < 0.8 || rh < 0.8 {
            continue;
        }
        let vis_r = if gap > 0.0 && rw >= 4.0 && rh >= 4.0 {
            [
                raw_r[0] + half_gap,
                raw_r[1] + half_gap,
                raw_r[2] - half_gap,
                raw_r[3] - half_gap,
            ]
        } else {
            raw_r
        };
        if cid == NO_NODE {
            fill_striped_free_space(rgba, req.width as usize, req.height as usize, vis_r, req.is_dark);
            let label = format_tile_label(
                tr(req.lang, "Свободное место", "Free space"),
                snap.volume_free_bytes,
                req.size_unit,
                req.lang,
                req.show_labels,
                rw,
                rh,
                56.0 * dpi,
                20.0 * dpi,
            );
            hits.push(HitRect {
                rect: raw_r,
                full_rect: raw_r,
                node_id: NO_NODE,
                is_dir: false,
                is_dir_header: false,
                is_dir_body: false,
                is_free_space: true,
                dimmed: false,
                depth,
                label,
            });
            continue;
        }

        let mut dir_surf = surf;
        dir_surf.scale(0.45);
        dir_surf.add_ridge(raw_r, 0.22);

        let is_dir = snap.nodes.get(cid as usize).is_some_and(|n| n.is_dir());
        let has_children = is_dir && !snap.node_children(cid).is_empty();
        let dimmed = filter_active && !dir_contains_match(snap, cid, q_lower, req.filter_ext, 4);
        let sz = snap.node_size(cid, req.size_mode);

        if has_children && depth < 10 && rw >= 44.0 * dpi && rh >= 28.0 * dpi {
            let hdr_rgb = shift_brightness(
                style.header_bg_rgb,
                if req.is_dark { (depth as i16) * 4 } else { -(depth as i16) * 4 },
            );
            let hdr_rect = [raw_r[0], raw_r[1], raw_r[2], raw_r[1] + hdr_h];
            fill_solid_rect(rgba, req.width as usize, req.height as usize, hdr_rect, hdr_rgb);
            hits.push(HitRect {
                rect: hdr_rect,
                full_rect: raw_r,
                node_id: cid,
                is_dir: true,
                is_dir_header: true,
                is_dir_body: false,
                is_free_space: false,
                dimmed,
                depth,
                label: format_folder_hdr_label(
                    snap.node_name(cid),
                    sz,
                    req.size_unit,
                    req.lang,
                    req.show_labels,
                ),
            });
            hits.push(HitRect {
                rect: raw_r,
                full_rect: raw_r,
                node_id: cid,
                is_dir: true,
                is_dir_header: false,
                is_dir_body: true,
                is_free_space: false,
                dimmed,
                depth,
                label: None,
            });
            let body = [raw_r[0], raw_r[1] + hdr_h, raw_r[2], raw_r[3]];
            layout_and_paint_classic(
                req,
                rgba,
                hits,
                cid,
                body,
                dir_surf,
                height * 0.85,
                depth + 1,
                q_lower,
                filter_active,
            );
            if depth <= 1 {
                let border_alpha = if depth == 0 { 0.72 } else { 0.45 };
                stroke_rect_1px(rgba, req.width as usize, req.height as usize, raw_r, style.border_rgb, border_alpha);
            }
        } else if has_children && depth < 16 && rw >= 2.0 && rh >= 2.0 {
            hits.push(HitRect {
                rect: raw_r,
                full_rect: raw_r,
                node_id: cid,
                is_dir: true,
                is_dir_header: false,
                is_dir_body: true,
                is_free_space: false,
                dimmed,
                depth,
                label: None,
            });
            layout_and_paint_classic(
                req,
                rgba,
                hits,
                cid,
                raw_r,
                dir_surf,
                height * 0.85,
                depth + 1,
                q_lower,
                filter_active,
            );
        } else {
            let mut tile_surf = surf;
            tile_surf.scale(0.35);
            tile_surf.add_ridge(vis_r, 0.30);
            let base = apply_dim(snap.node_color(cid), req.bg_rgb, dimmed);
            fill_themed_tile(
                rgba,
                req.width as usize,
                req.height as usize,
                vis_r,
                tile_surf,
                base,
                req.color_scheme,
                req.is_dark,
                None,
            );
            let label = format_tile_label(
                snap.node_name(cid),
                sz,
                req.size_unit,
                req.lang,
                req.show_labels,
                rw,
                rh,
                56.0 * dpi,
                20.0 * dpi,
            );
            hits.push(HitRect {
                rect: raw_r,
                full_rect: raw_r,
                node_id: cid,
                is_dir,
                is_dir_header: false,
                is_dir_body: false,
                is_free_space: false,
                dimmed,
                depth,
                label,
            });
        }
    }
}

fn scheme_sv(scheme: MapColorScheme) -> (f32, f32) {
    match scheme {
        MapColorScheme::ClassicWiz => (0.80, 0.86),
        MapColorScheme::CyberNeon => (0.94, 0.98),
        MapColorScheme::SoftFlat => (0.50, 0.87),
        MapColorScheme::SunsetMetal => (0.76, 0.84),
    }
}

fn blend_rgb(a: [u8; 3], b: [u8; 3], t: f32) -> [u8; 3] {
    let inv = 1.0 - t;
    [
        (a[0] as f32 * inv + b[0] as f32 * t).round().clamp(0.0, 255.0) as u8,
        (a[1] as f32 * inv + b[1] as f32 * t).round().clamp(0.0, 255.0) as u8,
        (a[2] as f32 * inv + b[2] as f32 * t).round().clamp(0.0, 255.0) as u8,
    ]
}

#[allow(clippy::too_many_arguments)]
fn collect_sunburst_arcs(
    req: &RenderRequest,
    node_id: u32,
    depth: u8,
    a0: f32,
    a1: f32,
    inner_r: f32,
    ring_w: f32,
    parent_hue: f32,
    q_lower: &str,
    filter_active: bool,
    arcs: &mut Vec<(HitArc, [u8; 3])>,
) {
    const MAX_RINGS: u8 = 5;
    const MIN_ANGLE: f32 = 0.012;
    if depth >= MAX_RINGS || (a1 - a0) < MIN_ANGLE {
        return;
    }
    let snap = &req.snapshot;
    let children = snap.node_children(node_id);
    if children.is_empty() {
        return;
    }
    let total: f64 = children
        .iter()
        .map(|&cid| snap.node_size(cid, req.size_mode) as f64)
        .sum();
    if total <= 0.0 {
        return;
    }

    let (base_sat, base_val) = scheme_sv(req.color_scheme);
    let r_in = inner_r + (depth as f32) * ring_w + 1.5;
    let r_out = inner_r + ((depth + 1) as f32) * ring_w - 1.5;
    let span = a1 - a0;
    let mut cur = a0;

    for (idx, &cid) in children.iter().take(120).enumerate() {
        let sz = snap.node_size(cid, req.size_mode) as f64;
        if sz <= 0.0 {
            continue;
        }
        let d_ang = (span as f64 * (sz / total)) as f32;
        if d_ang < MIN_ANGLE {
            break; // sorted descending
        }
        let next = (cur + d_ang).min(a1);
        let is_dir = snap.nodes.get(cid as usize).is_some_and(|n| n.is_dir());
        let dimmed = filter_active && !dir_contains_match(snap, cid, q_lower, req.filter_ext, 4);

        let mid_ang_deg = ((cur + next) * 0.5).to_degrees().rem_euclid(360.0);
        let branch_hue = if depth == 0 {
            (mid_ang_deg * 0.72 + (idx as f32) * 137.508 * 0.28).rem_euclid(360.0)
        } else {
            let offset = if idx % 2 == 0 { 1.0 } else { -1.0 } * ((idx.min(5) as f32) * 3.5 + 4.0);
            (parent_hue + offset).rem_euclid(360.0)
        };
        let sat = (base_sat - (depth as f32) * 0.05).clamp(0.36, 0.98);
        let val = (base_val + (depth as f32) * 0.03).clamp(0.65, 1.0);
        let branch_rgb = hsv_to_rgb(branch_hue, sat, val);
        let mut color = if is_dir {
            branch_rgb
        } else {
            // Blend 65% vivid extension color + 35% branch hue so file types stand out inside each ring!
            blend_rgb(snap.node_color(cid), branch_rgb, 0.35)
        };
        color = apply_dim(color, req.bg_rgb, dimmed);

        let arc_len_px = (r_in + r_out) * 0.5 * (next - cur);
        let label = if req.show_labels && arc_len_px >= 54.0 && ring_w >= 20.0 {
            Some(snap.node_name(cid).to_string())
        } else {
            None
        };
        arcs.push((
            HitArc {
                r_in,
                r_out,
                a0: cur,
                a1: next,
                node_id: cid,
                is_dir,
                dimmed,
                depth,
                color,
                label,
            },
            color,
        ));

        if is_dir && !snap.node_children(cid).is_empty() && depth + 1 < MAX_RINGS {
            collect_sunburst_arcs(
                req,
                cid,
                depth + 1,
                cur,
                next,
                inner_r,
                ring_w,
                branch_hue,
                q_lower,
                filter_active,
                arcs,
            );
        }
        cur = next;
    }
}

pub fn render_map(req: &RenderRequest) -> RenderOutput {
    let w = req.width.max(32);
    let h = req.height.max(32);
    let style = map_theme_style(req.color_scheme, req.is_dark);
    let bg_fill = if req.mode == MapMode::Sunburst {
        req.bg_rgb
    } else {
        style.gap_rgb
    };
    let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
    for px in rgba.chunks_exact_mut(4) {
        px[0] = bg_fill[0];
        px[1] = bg_fill[1];
        px[2] = bg_fill[2];
        px[3] = 255;
    }

    let q_lower = req.filter_query.trim().to_lowercase();
    let filter_active = !q_lower.is_empty() || req.filter_ext.is_some();
    let mut hit_rects = Vec::new();
    let mut hit_arcs = Vec::new();
    let mut sunburst_center = [w as f32 * 0.5, h as f32 * 0.5];
    let mut sunburst_inner_r = 0.0_f32;

    let dpi = req.dpi_scale.clamp(1.0, 2.5);
    match req.mode {
        MapMode::Modern => {
            let g = if style.gap_px > 0.0 {
                (style.gap_px * dpi).round().max(1.0)
            } else {
                0.0
            };
            layout_and_paint_modern(
                req,
                &mut rgba,
                &mut hit_rects,
                req.root_node,
                [g, g, w as f32 - g, h as f32 - g],
                0,
                &q_lower,
                filter_active,
            );
        }
        MapMode::Classic => {
            let body_rect = if w >= (80.0 * dpi) as u32 && h >= (60.0 * dpi) as u32 {
                let hdr_h = (13.0 * dpi).round();
                let root_hdr = [0.0, 0.0, w as f32, hdr_h];
                fill_solid_rect(&mut rgba, w as usize, h as usize, root_hdr, style.header_bg_rgb);
                let sz = req.snapshot.node_size(req.root_node, req.size_mode);
                hit_rects.push(HitRect {
                    rect: root_hdr,
                    full_rect: [0.0, 0.0, w as f32, h as f32],
                    node_id: req.root_node,
                    is_dir: true,
                    is_dir_header: true,
                    is_dir_body: false,
                    is_free_space: false,
                    dimmed: false,
                    depth: 0,
                    label: format_folder_hdr_label(
                        req.snapshot.node_name(req.root_node),
                        sz,
                        req.size_unit,
                        req.lang,
                        req.show_labels,
                    ),
                });
                [0.0, hdr_h, w as f32, h as f32]
            } else {
                [0.0, 0.0, w as f32, h as f32]
            };
            layout_and_paint_classic(
                req,
                &mut rgba,
                &mut hit_rects,
                req.root_node,
                body_rect,
                CushionSurface::flat(),
                0.5,
                0,
                &q_lower,
                filter_active,
            );
        }
        MapMode::Sunburst => {
            let cx = w as f32 * 0.5;
            let cy = h as f32 * 0.5;
            let max_r = (w.min(h) as f32 * 0.46).max(24.0);
            let inner_r = (max_r * 0.25).max(16.0);
            let ring_w = (max_r - inner_r) / 5.0;
            sunburst_center = [cx, cy];
            sunburst_inner_r = inner_r;

            let mut colored_arcs: Vec<(HitArc, [u8; 3])> = Vec::new();
            collect_sunburst_arcs(
                req,
                req.root_node,
                0,
                0.0,
                std::f32::consts::TAU,
                inner_r,
                ring_w,
                0.0,
                &q_lower,
                filter_active,
                &mut colored_arcs,
            );

            // Rasterize each arc with theme-matched radial shading and gap width
            let gap_px_base = style.gap_px.max(0.8);
            for (arc, color) in &colored_arcs {
                let x0 = ((cx - arc.r_out - 2.0).floor() as i32).max(0);
                let y0 = ((cy - arc.r_out - 2.0).floor() as i32).max(0);
                let x1 = ((cx + arc.r_out + 2.0).ceil() as i32).min(w as i32);
                let y1 = ((cy + arc.r_out + 2.0).ceil() as i32).min(h as i32);
                let gap_ang = (gap_px_base / ((arc.r_in + arc.r_out) * 0.5).max(1.0)).min(0.018);
                let a0 = arc.a0 + gap_ang * 0.5;
                let a1 = arc.a1 - gap_ang * 0.5;
                if a1 <= a0 {
                    continue;
                }
                let radial_span = (arc.r_out - arc.r_in).max(1.0);
                for py in y0..y1 {
                    let dy = (py as f32 + 0.5) - cy;
                    for px in x0..x1 {
                        let dx = (px as f32 + 0.5) - cx;
                        let r = (dx * dx + dy * dy).sqrt();
                        if r < arc.r_in - 1.0 || r > arc.r_out + 1.0 {
                            continue;
                        }
                        let mut ang = dy.atan2(dx);
                        if ang < 0.0 {
                            ang += std::f32::consts::TAU;
                        }
                        if ang < a0 - 0.01 || ang > a1 + 0.01 {
                            continue;
                        }
                        let r_cov = (r - (arc.r_in - 0.5))
                            .min((arc.r_out + 0.5) - r)
                            .clamp(0.0, 1.0);
                        let a_cov_px = ((ang - a0).min(a1 - ang) * r).clamp(0.0, 1.0);
                        let cov = r_cov * a_cov_px;
                        if cov > 0.01 {
                            let rn = ((r - arc.r_in) / radial_span).clamp(0.0, 1.0);
                            let shade = match req.color_scheme {
                                MapColorScheme::ClassicWiz => 0.88 + 0.18 * (1.0 - (rn - 0.35).abs()),
                                MapColorScheme::CyberNeon => {
                                    if rn > 0.88 { 1.24 } else { 1.06 - rn * 0.24 }
                                }
                                MapColorScheme::SoftFlat => 1.00 - rn * 0.08,
                                MapColorScheme::SunsetMetal => {
                                    if rn < 0.12 { 1.20 } else if rn > 0.90 { 0.68 } else { 0.78 + 0.34 * (1.0 - (rn - 0.38).abs()) }
                                }
                            };
                            let shaded = [
                                (color[0] as f32 * shade).round().clamp(0.0, 255.0) as u8,
                                (color[1] as f32 * shade).round().clamp(0.0, 255.0) as u8,
                                (color[2] as f32 * shade).round().clamp(0.0, 255.0) as u8,
                            ];
                            blend_px(&mut rgba, w as usize, px, py, shaded, cov);
                        }
                    }
                }
            }
            hit_arcs = colored_arcs.into_iter().map(|(a, _)| a).collect();
        }
    }

    RenderOutput {
        generation: req.generation,
        width: w,
        height: h,
        rgba,
        hit_rects,
        hit_arcs,
        sunburst_center,
        sunburst_inner_r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk_analyzer::model::{node_flags, ExtRegistry, FileNode, ScanEngine, StringPool, NO_NODE};

    fn sample_snapshot() -> Arc<ScanSnapshot> {
        let mut pool = StringPool::default();
        let (r0, rl0) = pool.push("C:");
        let (d0, dl0) = pool.push("Games");
        let (f0, fl0) = pool.push("huge.pak");
        let (f1, fl1) = pool.push("video.mp4");
        let mut ext = ExtRegistry::default();
        let pak = ext.intern("huge.pak");
        let mp4 = ext.intern("video.mp4");
        ext.add_file(pak, 7000, 7000);
        ext.add_file(mp4, 3000, 3000);

        let mut snap = ScanSnapshot {
            target_label: "[C:]".into(),
            root_path: "C:\\".into(),
            scan_engine: ScanEngine::NtfsMft,
            is_complete: true,
            is_cancelled: false,
            error: None,
            elapsed_ms: 1,
            scanned_files: 2,
            scanned_dirs: 1,
            skipped_errors: 0,
            cloud_placeholders: 0,
            hardlink_dups: 0,
            volume_total_bytes: 20_000,
            volume_free_bytes: 10_000,
            nodes: vec![
                FileNode {
                    parent: NO_NODE,
                    name_off: r0,
                    name_len: rl0,
                    flags: node_flags::DIR,
                    ..Default::default()
                },
                FileNode {
                    parent: 0,
                    name_off: d0,
                    name_len: dl0,
                    flags: node_flags::DIR,
                    ..Default::default()
                },
                FileNode {
                    parent: 1,
                    name_off: f0,
                    name_len: fl0,
                    ext_id: pak,
                    logical_size: 7000,
                    physical_size: 7000,
                    ..Default::default()
                },
                FileNode {
                    parent: 0,
                    name_off: f1,
                    name_len: fl1,
                    ext_id: mp4,
                    logical_size: 3000,
                    physical_size: 3000,
                    ..Default::default()
                },
            ],
            children: Vec::new(),
            strings: pool,
            ext_stats: ext.stats,
            ext_order_phys: Vec::new(),
            ext_order_log: Vec::new(),
        };
        snap.finalize_tree();
        Arc::new(snap)
    }

    #[test]
    fn renders_all_three_modes_and_hits_nodes() {
        let snap = sample_snapshot();
        for scheme in MapColorScheme::ALL {
            for mode in MapMode::ALL {
                let out = render_map(&RenderRequest {
                    generation: 1,
                    snapshot: snap.clone(),
                    root_node: 0,
                    width: 240,
                    height: 160,
                    dpi_scale: 1.0,
                    mode,
                    size_mode: SizeMode::Physical,
                    is_dark: true,
                    bg_rgb: [14, 19, 24],
                    filter_query: String::new(),
                    filter_ext: None,
                    show_labels: true,
                    show_free_space: mode == MapMode::Classic,
                    size_unit: SizeUnit::Dynamic,
                    lang: Language::Ru,
                    color_scheme: scheme,
                });
                assert_eq!(out.rgba.len(), 240 * 160 * 4);
                let probe = if mode == MapMode::Sunburst {
                    out.hit_test(120.0 + 24.0, 80.0)
                } else if mode == MapMode::Classic {
                    assert!(
                        out.hit_free_space(40.0, 80.0),
                        "expected free-space tile on left half in Classic mode ({scheme:?})"
                    );
                    // Games folder header sits at top-right inside root body (y = 13..26)
                    let dir_hit = out.hit_test(180.0, 19.0);
                    assert_eq!(
                        dir_hit,
                        Some(1),
                        "expected Games folder header hit in Classic mode ({scheme:?})"
                    );
                    // Exact edges must not fall into a dead zone on any theme
                    assert_eq!(
                        out.hit_test(120.0, 19.0),
                        Some(1),
                        "expected exact left-edge hit on Games header ({scheme:?})"
                    );
                    assert_eq!(
                        out.hit_test(120.0, 159.0),
                        Some(3),
                        "expected exact left-edge hit on bottom-right file ({scheme:?})"
                    );
                    let full = out.rect_for_node(1).expect("Games full_rect");
                    assert!(
                        full[3] - full[1] > 30.0,
                        "expected full folder rect taller than header strip: {full:?}"
                    );
                    dir_hit
                } else {
                    // Exact seam between Games (0..168) and video.mp4 (168..240)
                    assert!(
                        out.hit_test(168.0, 80.0).is_some(),
                        "expected exact seam hit in Modern mode ({scheme:?})"
                    );
                    out.hit_test(40.0, 80.0)
                };
                assert!(probe.is_some(), "expected hit_test match in {mode:?} ({scheme:?})");
                if mode == MapMode::Classic {
                    assert!(
                        out.hit_rects.iter().any(|hr| hr.is_free_space),
                        "expected free-space tile in Classic mode when show_free_space=true"
                    );
                }
            }
        }
    }

    #[test]
    fn renders_dense_micro_blocks_vividly_and_clickably() {
        use std::collections::HashSet;

        let mut pool = StringPool::default();
        let (r0, rl0) = pool.push("C:");
        let mut ext = ExtRegistry::default();
        let exts = ["dll", "bin", "dat", "png", "txt", "lib"];
        let mut nodes = vec![FileNode {
            parent: NO_NODE,
            name_off: r0,
            name_len: rl0,
            flags: node_flags::DIR,
            ..Default::default()
        }];
        let mut total_sz = 0u64;
        for i in 0..300u64 {
            let e = exts[(i as usize) % exts.len()];
            let fname = format!("f{i}.{e}");
            let (off, len) = pool.push(&fname);
            let eid = ext.intern(&fname);
            let sz = 100 + (i % 25) * 10;
            ext.add_file(eid, sz, sz);
            total_sz += sz;
            nodes.push(FileNode {
                parent: 0,
                name_off: off,
                name_len: len,
                ext_id: eid,
                logical_size: sz,
                physical_size: sz,
                ..Default::default()
            });
        }
        let mut snap = ScanSnapshot {
            target_label: "[C:]".into(),
            root_path: "C:\\".into(),
            scan_engine: ScanEngine::NtfsMft,
            is_complete: true,
            is_cancelled: false,
            error: None,
            elapsed_ms: 1,
            scanned_files: 300,
            scanned_dirs: 0,
            skipped_errors: 0,
            cloud_placeholders: 0,
            hardlink_dups: 0,
            volume_total_bytes: total_sz,
            volume_free_bytes: 0,
            nodes,
            children: Vec::new(),
            strings: pool,
            ext_stats: ext.stats,
            ext_order_phys: Vec::new(),
            ext_order_log: Vec::new(),
        };
        snap.finalize_tree();
        snap.apply_ranked_colors(MapColorScheme::ClassicWiz);

        let out = render_map(&RenderRequest {
            generation: 1,
            snapshot: Arc::new(snap),
            root_node: 0,
            width: 300,
            height: 200,
            dpi_scale: 1.0,
            mode: MapMode::Classic,
            size_mode: SizeMode::Physical,
            is_dark: true,
            bg_rgb: [14, 19, 24],
            filter_query: String::new(),
            filter_ext: None,
            show_labels: true,
            show_free_space: false,
            size_unit: SizeUnit::Dynamic,
            lang: Language::Ru,
            color_scheme: MapColorScheme::ClassicWiz,
        });

        let leaves: HashSet<u32> = out
            .hit_rects
            .iter()
            .filter(|hr| !hr.is_dir_header && !hr.is_dir_body && !hr.is_free_space)
            .map(|hr| hr.node_id)
            .collect();
        assert!(
            leaves.len() > 150,
            "expected > 150 distinct clickable leaf blocks, got {}",
            leaves.len()
        );

        // Verify exact edge hit-testing across micro blocks (zero dead zones)
        for hr in out.hit_rects.iter().filter(|hr| !hr.is_dir_header && !hr.is_dir_body) {
            let hit = out.hit_test(hr.rect[0] + 0.1, hr.rect[1] + 0.1);
            assert!(hit.is_some(), "expected corner hit on {:?}", hr.rect);
        }

        // Verify body pixels stay vivid rather than turning black/muddy from gaps or dark borders
        let mut vivid = 0usize;
        let mut gap_pixels = 0usize;
        let mut total_px = 0usize;
        for y in 13..200usize {
            for x in 0..300usize {
                let idx = (y * 300 + x) * 4;
                let (r, g, b) = (out.rgba[idx], out.rgba[idx + 1], out.rgba[idx + 2]);
                if r.max(g).max(b) > 80 {
                    vivid += 1;
                }
                if r == 36 && g == 38 && b == 42 {
                    gap_pixels += 1;
                }
                total_px += 1;
            }
        }
        assert!(
            vivid * 20 > total_px * 13,
            "expected >65% vivid body pixels (excluding cushion creases/shadows), got {vivid}/{total_px}"
        );
        assert!(
            gap_pixels * 50 < total_px,
            "expected <2% empty gap pixels in zero-gap Classic mode, got {gap_pixels}/{total_px}"
        );

        // Direct 2x2 micro-tile guard check
        let mut tiny = vec![0u8; 4 * 4 * 4];
        fill_cushion_rect(
            &mut tiny,
            4,
            4,
            [0.0, 0.0, 2.0, 2.0],
            CushionSurface::flat(),
            [200, 100, 50],
        );
        assert!(tiny[0] >= 180, "expected bright 2x2 pixel without dark border, got {}", tiny[0]);
    }

    #[test]
    fn cushion_stays_bright_even_at_deep_nesting() {
        let mut pool = StringPool::default();
        let (r0, rl0) = pool.push("C:");
        let mut nodes = vec![FileNode {
            parent: NO_NODE,
            name_off: r0,
            name_len: rl0,
            flags: node_flags::DIR,
            ..Default::default()
        }];
        let mut parent = 0u32;
        for depth in 0..6u32 {
            let (off, len) = pool.push(&format!("D{depth}"));
            let id = nodes.len() as u32;
            nodes.push(FileNode {
                parent,
                name_off: off,
                name_len: len,
                flags: node_flags::DIR,
                ..Default::default()
            });
            parent = id;
        }
        let mut ext = ExtRegistry::default();
        let eid = ext.intern("big.bin");
        ext.add_file(eid, 10_000, 10_000);
        let (foff, flen) = pool.push("big.bin");
        let leaf_id = nodes.len() as u32;
        nodes.push(FileNode {
            parent,
            name_off: foff,
            name_len: flen,
            ext_id: eid,
            logical_size: 10_000,
            physical_size: 10_000,
            ..Default::default()
        });

        let mut snap = ScanSnapshot {
            target_label: "[C:]".into(),
            root_path: "C:\\".into(),
            scan_engine: ScanEngine::NtfsMft,
            is_complete: true,
            is_cancelled: false,
            error: None,
            elapsed_ms: 1,
            scanned_files: 1,
            scanned_dirs: 6,
            skipped_errors: 0,
            cloud_placeholders: 0,
            hardlink_dups: 0,
            volume_total_bytes: 10_000,
            volume_free_bytes: 0,
            nodes,
            children: Vec::new(),
            strings: pool,
            ext_stats: ext.stats,
            ext_order_phys: Vec::new(),
            ext_order_log: Vec::new(),
        };
        snap.finalize_tree_with_scheme(MapColorScheme::ClassicWiz);

        let out = render_map(&RenderRequest {
            generation: 1,
            snapshot: Arc::new(snap),
            root_node: 0,
            width: 320,
            height: 260,
            dpi_scale: 1.0,
            mode: MapMode::Classic,
            size_mode: SizeMode::Physical,
            is_dark: true,
            bg_rgb: [14, 19, 24],
            filter_query: String::new(),
            filter_ext: None,
            show_labels: false,
            show_free_space: false,
            size_unit: SizeUnit::Dynamic,
            lang: Language::Ru,
            color_scheme: MapColorScheme::ClassicWiz,
        });

        let r = out.rect_for_node(leaf_id).expect("depth-6 leaf rect");
        let cx = ((r[0] + r[2]) * 0.5) as usize;
        let cy = ((r[1] + r[3]) * 0.5) as usize;
        let c_idx = (cy * 320 + cx) * 4;
        let c_max = out.rgba[c_idx].max(out.rgba[c_idx + 1]).max(out.rgba[c_idx + 2]);
        assert!(c_max > 140, "expected bright center at depth 6, got {c_max}");

        // Bottom-right interior (avoiding 1px trailing crease) must stay vibrant, not black shadow
        let brx = (r[2].floor() as usize).saturating_sub(5).max(cx);
        let bry = (r[3].floor() as usize).saturating_sub(5).max(cy);
        let br_idx = (bry * 320 + brx) * 4;
        let br_max = out.rgba[br_idx].max(out.rgba[br_idx + 1]).max(out.rgba[br_idx + 2]);
        assert!(br_max >= 65, "expected non-black bottom-right interior at depth 6, got {br_max}");
    }
}
