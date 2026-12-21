// SPDX-License-Identifier: Apache-2.0

//! Color-to-AMS tray matching using HSL hue buckets and CIE Lab ΔE perceptual distance.

use std::fmt;

use serde::Serialize;
use thiserror::Error;

use crate::slicer::vortek::{LoadedTray, TraySource};

/// Maximum CIE76 ΔE distance accepted for a hex color query.
const MAX_HEX_DELTA_E: f64 = 35.0;

/// Successful color-to-AMS tray match.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ColorMatch {
    /// Matched AMS or external tray.
    pub source: TraySource,
    /// Material loaded in the matched tray.
    pub material: String,
    /// Raw color string reported by the tray.
    pub color: String,
    /// CIE76 ΔE perceptual distance from the query color.
    pub delta_e: f64,
}

/// Fail-closed error returned when no loaded tray matches a color query.
#[derive(Debug, Clone, PartialEq, Error)]
pub enum ColorMatchError {
    #[error("unrecognized color query '{query}'")]
    InvalidQuery { query: String },

    #[error("no loaded tray matches color '{query}'{} (loaded: {})", format_material(material.as_deref()), format_loaded(loaded))]
    NoMatch {
        query: String,
        material: Option<String>,
        loaded: Vec<String>,
    },
}

fn format_material(material: Option<&str>) -> String {
    match material {
        Some(m) => format!(" with material '{m}'"),
        None => String::new(),
    }
}

fn format_loaded(loaded: &[String]) -> String {
    if loaded.is_empty() {
        "none".to_owned()
    } else {
        loaded.join(", ")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HueBucket {
    Black,
    White,
    Gray,
    Red,
    Orange,
    Yellow,
    Green,
    Cyan,
    Blue,
    Purple,
    Pink,
    Brown,
}

impl fmt::Display for TraySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ams { ams_id, slot_id } => write!(f, "ams{ams_id}:{slot_id}"),
            Self::External => f.write_str("ext"),
        }
    }
}

/// Matches a color query (named English color or `#RRGGBB` / `RRGGBBAA` hex) and optional
/// material against loaded AMS/external trays using HSL hue buckets and CIE Lab ΔE distance.
///
/// Fails closed with the list of currently loaded trays when no tray matches.
pub fn match_tray_by_color(
    trays: &[LoadedTray],
    color_query: &str,
    material: Option<&str>,
) -> Result<ColorMatch, ColorMatchError> {
    let trimmed = color_query.trim();
    if trimmed.is_empty() {
        return Err(ColorMatchError::InvalidQuery {
            query: color_query.to_owned(),
        });
    }

    let (target_rgb, required_bucket) = if let Some(rgb) = parse_hex_rgb(trimmed) {
        (rgb, None)
    } else if let Some((rgb, bucket)) = parse_named_color(trimmed) {
        (rgb, Some(bucket))
    } else {
        return Err(ColorMatchError::InvalidQuery {
            query: color_query.to_owned(),
        });
    };

    let target_lab = rgb_to_lab(target_rgb);
    let mut best: Option<ColorMatch> = None;

    for tray in trays {
        if let Some(req_mat) = material
            && !tray.material.eq_ignore_ascii_case(req_mat.trim())
        {
            continue;
        }
        let Some(ref raw_color) = tray.color else {
            continue;
        };
        let Some(tray_rgb) = parse_hex_rgb(raw_color) else {
            continue;
        };

        if let Some(bucket) = required_bucket
            && classify_hsl_bucket(tray_rgb) != bucket
        {
            continue;
        }

        let delta_e = delta_e_76(target_lab, rgb_to_lab(tray_rgb));
        if required_bucket.is_none() && delta_e > MAX_HEX_DELTA_E {
            continue;
        }

        let is_better = best.as_ref().is_none_or(|b| delta_e < b.delta_e);
        if is_better {
            best = Some(ColorMatch {
                source: tray.source,
                material: tray.material.clone(),
                color: raw_color.clone(),
                delta_e,
            });
        }
    }

    best.ok_or_else(|| ColorMatchError::NoMatch {
        query: color_query.to_owned(),
        material: material.map(str::to_owned),
        loaded: trays
            .iter()
            .map(|t| {
                format!(
                    "{} {} ({})",
                    t.source,
                    t.material,
                    t.color.as_deref().unwrap_or("unknown")
                )
            })
            .collect(),
    })
}

fn parse_hex_rgb(raw: &str) -> Option<[u8; 3]> {
    let hex = raw.trim().trim_start_matches('#');
    if !matches!(hex.len(), 6 | 8) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
    let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
    let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
    Some([r, g, b])
}

fn parse_named_color(raw: &str) -> Option<([u8; 3], HueBucket)> {
    match raw.to_ascii_lowercase().as_str() {
        "black" | "matte black" | "charcoal" => Some(([20, 20, 20], HueBucket::Black)),
        "white" | "ivory" | "jade white" => Some(([245, 245, 245], HueBucket::White)),
        "gray" | "grey" | "silver" | "ash" => Some(([140, 140, 140], HueBucket::Gray)),
        "red" | "crimson" | "scarlet" | "maroon" => Some(([210, 35, 35], HueBucket::Red)),
        "orange" | "tangerine" => Some(([240, 130, 25], HueBucket::Orange)),
        "yellow" | "gold" | "lemon" => Some(([240, 210, 30], HueBucket::Yellow)),
        "green" | "lime" | "olive" | "emerald" => Some(([35, 175, 65], HueBucket::Green)),
        "cyan" | "teal" | "turquoise" | "aqua" => Some(([20, 185, 195], HueBucket::Cyan)),
        "blue" | "navy" | "cobalt" | "sky blue" => Some(([35, 95, 220], HueBucket::Blue)),
        "purple" | "violet" | "lavender" | "indigo" => Some(([135, 55, 205], HueBucket::Purple)),
        "pink" | "magenta" | "rose" | "fuchsia" => Some(([235, 75, 165], HueBucket::Pink)),
        "brown" | "tan" | "beige" | "bronze" => Some(([145, 90, 45], HueBucket::Brown)),
        _ => None,
    }
}

fn rgb_to_hsl([r, g, b]: [u8; 3]) -> (f64, f64, f64) {
    let rf = f64::from(r) / 255.0;
    let gf = f64::from(g) / 255.0;
    let bf = f64::from(b) / 255.0;
    let max = rf.max(gf).max(bf);
    let min = rf.min(gf).min(bf);
    let l = (max + min) / 2.0;
    let d = max - min;
    if d < 1e-6 {
        return (0.0, 0.0, l);
    }
    let s = if l > 0.5 {
        d / (2.0 - max - min)
    } else {
        d / (max + min)
    };
    let mut h = if (max - rf).abs() < 1e-6 {
        (gf - bf) / d + if gf < bf { 6.0 } else { 0.0 }
    } else if (max - gf).abs() < 1e-6 {
        (bf - rf) / d + 2.0
    } else {
        (rf - gf) / d + 4.0
    };
    h *= 60.0;
    (h, s, l)
}

fn classify_hsl_bucket(rgb: [u8; 3]) -> HueBucket {
    let (h, s, l) = rgb_to_hsl(rgb);
    if l < 0.14 {
        return HueBucket::Black;
    }
    if l > 0.88 && s < 0.20 {
        return HueBucket::White;
    }
    if s < 0.16 {
        return HueBucket::Gray;
    }
    if (15.0..48.0).contains(&h) && l < 0.45 {
        return HueBucket::Brown;
    }
    if !(15.0..345.0).contains(&h) {
        HueBucket::Red
    } else if h < 45.0 {
        HueBucket::Orange
    } else if h < 72.0 {
        HueBucket::Yellow
    } else if h < 165.0 {
        HueBucket::Green
    } else if h < 200.0 {
        HueBucket::Cyan
    } else if h < 258.0 {
        HueBucket::Blue
    } else if h < 305.0 {
        HueBucket::Purple
    } else {
        HueBucket::Pink
    }
}

fn srgb_to_linear(c: u8) -> f64 {
    let v = f64::from(c) / 255.0;
    if v <= 0.04045 {
        v / 12.92
    } else {
        ((v + 0.055) / 1.055).powf(2.4)
    }
}

fn lab_f(t: f64) -> f64 {
    if t > 0.008_856 {
        t.cbrt()
    } else {
        7.787 * t + 16.0 / 116.0
    }
}

fn rgb_to_lab([r, g, b]: [u8; 3]) -> (f64, f64, f64) {
    let rl = srgb_to_linear(r);
    let gl = srgb_to_linear(g);
    let bl = srgb_to_linear(b);

    // sRGB D65 -> XYZ
    let x = (0.412_456_4 * rl + 0.357_576_1 * gl + 0.180_437_5 * bl) / 0.950_47;
    let y = 0.212_672_9 * rl + 0.715_152_2 * gl + 0.072_175_0 * bl;
    let z = (0.019_333_9 * rl + 0.119_192_0 * gl + 0.950_304_1 * bl) / 1.088_83;

    let fx = lab_f(x);
    let fy = lab_f(y);
    let fz = lab_f(z);

    let l = 116.0 * fy - 16.0;
    let a = 500.0 * (fx - fy);
    let b_lab = 200.0 * (fy - fz);
    (l, a, b_lab)
}

fn delta_e_76(a: (f64, f64, f64), b: (f64, f64, f64)) -> f64 {
    let dl = a.0 - b.0;
    let da = a.1 - b.1;
    let db = a.2 - b.2;
    (dl * dl + da * da + db * db).sqrt()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slicer::vortek::FeedSide;

    fn sample_trays() -> Vec<LoadedTray> {
        vec![
            LoadedTray {
                source: TraySource::Ams {
                    ams_id: 0,
                    slot_id: 0,
                },
                material: "PLA".to_owned(),
                color: Some("00AE42FF".to_owned()),
                feed: FeedSide::Both,
            },
            LoadedTray {
                source: TraySource::Ams {
                    ams_id: 0,
                    slot_id: 1,
                },
                material: "PETG".to_owned(),
                color: Some("161616FF".to_owned()),
                feed: FeedSide::Both,
            },
            LoadedTray {
                source: TraySource::Ams {
                    ams_id: 0,
                    slot_id: 2,
                },
                material: "PLA".to_owned(),
                color: Some("C12E1FFF".to_owned()),
                feed: FeedSide::Both,
            },
        ]
    }

    #[test]
    fn matches_named_and_hex_colors_and_fails_closed_with_loaded_list() -> Result<(), ColorMatchError>
    {
        let trays = sample_trays();

        let green = match_tray_by_color(&trays, "green", Some("PLA"))?;
        assert_eq!(
            green.source,
            TraySource::Ams {
                ams_id: 0,
                slot_id: 0
            }
        );

        let black = match_tray_by_color(&trays, "black", None)?;
        assert_eq!(
            black.source,
            TraySource::Ams {
                ams_id: 0,
                slot_id: 1
            }
        );

        let hex_red = match_tray_by_color(&trays, "#C03020", Some("PLA"))?;
        assert_eq!(
            hex_red.source,
            TraySource::Ams {
                ams_id: 0,
                slot_id: 2
            }
        );
        assert!(hex_red.delta_e < 5.0);

        let err = match_tray_by_color(&trays, "blue", Some("PLA"));
        assert!(matches!(
            err,
            Err(ColorMatchError::NoMatch { ref loaded, .. }) if loaded.len() == 3
        ));
        Ok(())
    }
}
