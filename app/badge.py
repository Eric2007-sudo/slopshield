from __future__ import annotations

import io
from xml.sax.saxutils import escape

from PIL import Image, ImageDraw, ImageFont

from app.models import ScanReport, Severity


def _score_color_hex(score: int) -> str:
    if score >= 85:
        return "#10b981"  # emerald
    if score >= 65:
        return "#f59e0b"  # amber
    return "#ef4444"  # crimson


def render_readme_badge_svg(report: ScanReport) -> str:
    """Render a crisp Shields.io-style SVG badge for GitHub READMEs."""
    color = _score_color_hex(report.score)
    right_text = escape(f"{report.score}/100 ({report.grade})")
    left_text = "SlopShield"
    left_w = 78
    right_w = max(84, len(right_text) * 7 + 16)
    total_w = left_w + right_w
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="20" role="img" aria-label="SlopShield: {right_text}">
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r"><rect width="{total_w}" height="20" rx="4" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="{left_w}" height="20" fill="#111827"/>
    <rect x="{left_w}" width="{right_w}" height="20" fill="{color}"/>
    <rect width="{total_w}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
    <text x="{left_w / 2:.1f}" y="14" font-weight="bold">{left_text}</text>
    <text x="{left_w + right_w / 2:.1f}" y="14" font-weight="bold">{right_text}</text>
  </g>
</svg>"""


def _load_font(size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = [
        "C:/Windows/Fonts/segoeui.ttf",
        "C:/Windows/Fonts/arial.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    ]
    for path in candidates:
        try:
            return ImageFont.truetype(path, size)
        except Exception:
            continue
    return ImageFont.load_default()


def render_share_card_png(report: ScanReport) -> bytes:
    """Render a 1200x630 social share / OG PNG score card using Pillow."""
    W, H = 1200, 630
    img = Image.new("RGB", (W, H), (10, 14, 24))
    draw = ImageDraw.Draw(img)

    accent = (16, 185, 129) if report.score >= 85 else ((245, 158, 11) if report.score >= 65 else (239, 68, 68))

    # Subtle border & top accent bar
    draw.rounded_rectangle([(28, 28), (W - 28, H - 28)], radius=24, fill=(17, 24, 39), outline=(45, 55, 72), width=2)
    draw.rectangle([(28, 28), (W - 28, 38)], fill=accent)

    f_brand = _load_font(26)
    f_title = _load_font(34)
    f_score = _load_font(120)
    f_sub = _load_font(23)
    f_small = _load_font(19)

    draw.text((70, 64), "SLOPSHIELD  //  VIBE CODING SECURITY AUDIT", fill=accent, font=f_brand)

    # Pixel-accurate truncation so target URL never collides with the right score box (x=820)
    max_title_w = 700
    target_disp = report.normalized_target
    while len(target_disp) > 12 and draw.textlength(target_disp, font=f_title) > max_title_w:
        target_disp = target_disp[:-4] + "..."
    draw.text((70, 122), target_disp, fill=(243, 244, 246), font=f_title)

    # Verdict pill (auto-sized cleanly with generous margin)
    verdict_w = min(680, max(360, int(draw.textlength(report.verdict_badge, font=f_sub)) + 52))
    draw.rounded_rectangle([(70, 184), (70 + verdict_w, 236)], radius=12, fill=(31, 41, 55), outline=accent, width=2)
    draw.text((94, 197), report.verdict_badge, fill=accent, font=f_sub)

    # Big score block on right (pixel-centered)
    draw.rounded_rectangle([(820, 110), (1120, 370)], radius=20, fill=(10, 14, 24), outline=accent, width=3)
    score_str = str(report.score)
    grade_str = f"GRADE  {report.grade}"
    sc_w = draw.textlength(score_str, font=f_score)
    gr_w = draw.textlength(grade_str, font=f_brand)
    draw.text((970 - sc_w / 2, 132), score_str, fill=accent, font=f_score)
    draw.text((970 - gr_w / 2, 288), grade_str, fill=(229, 231, 235), font=f_brand)

    # Severity breakdown chips
    active = report.active_findings
    counts = {
        "CRITICAL": sum(1 for f in active if f.severity == Severity.CRITICAL),
        "HIGH": sum(1 for f in active if f.severity == Severity.HIGH),
        "MEDIUM": sum(1 for f in active if f.severity == Severity.MEDIUM),
        "LOW": sum(1 for f in active if f.severity in (Severity.LOW, Severity.INFO)),
    }
    chip_colors = {
        "CRITICAL": (239, 68, 68),
        "HIGH": (249, 115, 22),
        "MEDIUM": (245, 158, 11),
        "LOW": (56, 189, 248),
    }
    x = 70
    for label, count in counts.items():
        col = chip_colors[label]
        draw.rounded_rectangle([(x, 275), (x + 165, 365)], radius=14, fill=(24, 32, 48), outline=col, width=2)
        draw.text((x + 18, 288), label, fill=col, font=f_small)
        draw.text((x + 18, 318), str(count), fill=(255, 255, 255), font=f_brand)
        x += 182

    # Roast summary wrapped cleanly
    roast = report.roast_summary.replace("\n", " ")
    wrapped_lines: list[str] = []
    words = roast.split()
    cur = ""
    for w in words:
        if len(cur) + len(w) + 1 <= 78:
            cur = f"{cur} {w}".strip()
        else:
            wrapped_lines.append(cur)
            cur = w
    if cur:
        wrapped_lines.append(cur)
    y = 415
    for line in wrapped_lines[:3]:
        draw.text((70, y), line, fill=(209, 213, 219), font=f_sub)
        y += 36

    # Footer
    draw.text(
        (70, 550),
        f"Scan ID: {report.scan_id}  |  Engine: {report.triage_engine}  |  Built for Merry Shipmas 2026",
        fill=(156, 163, 175),
        font=f_small,
    )

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()
