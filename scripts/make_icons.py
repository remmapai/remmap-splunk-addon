#!/usr/bin/env python3
"""Generate RemMap AI Security Splunk app icons (static/)."""
from pathlib import Path
from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent.parent / "TA-remmap-ai-security" / "static"
SLATE = (15, 23, 42, 255)      # #0F172A
CYAN = (56, 189, 248, 255)     # #38BDF8
TEAL = (16, 185, 129, 255)     # #10B981
S = 1152  # 16x supersample of 72


def render(alt: bool) -> Image.Image:
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    m = int(S * 0.02)
    d.rounded_rectangle([m, m, S - m, S - m], radius=int(S * 0.22), fill=SLATE)
    if alt:
        # subtle slate edge so the badge reads on dark app bars
        d.rounded_rectangle([m, m, S - m, S - m], radius=int(S * 0.22), outline=(51, 65, 85, 255), width=int(S * 0.025))
    cx, cy = S / 2, S * 0.50
    # shield outline
    w = S * 0.30
    top = S * 0.17
    sh = [
        (cx - w, top), (cx + w, top), (cx + w, S * 0.50),
        (cx + w * 0.72, S * 0.68), (cx, S * 0.84),
        (cx - w * 0.72, S * 0.68), (cx - w, S * 0.50),
    ]
    d.line(sh + [sh[0]], fill=CYAN, width=int(S * 0.055), joint="curve")
    # radar rings centered in shield
    rcx, rcy = cx, S * 0.47
    for r, col in ((S * 0.19, CYAN), (S * 0.105, TEAL)):
        d.ellipse([rcx - r, rcy - r, rcx + r, rcy + r], outline=col, width=int(S * 0.04))
    # sweep line
    import math
    ang = math.radians(-50)
    d.line([(rcx, rcy), (rcx + S * 0.19 * math.cos(ang), rcy + S * 0.19 * math.sin(ang))], fill=TEAL, width=int(S * 0.04))
    # center node + two detected nodes
    r = S * 0.035
    d.ellipse([rcx - r, rcy - r, rcx + r, rcy + r], fill=TEAL)
    for (nx, ny, rr) in ((cx - S * 0.13, S * 0.60, S * 0.028), (cx + S * 0.15, S * 0.36, S * 0.028)):
        d.ellipse([nx - rr, ny - rr, nx + rr, ny + rr], fill=CYAN)
    return img


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    base = render(False)
    alt = render(True)
    for name, src, size in (
        ("appIcon.png", base, 36), ("appIcon_2x.png", base, 72),
        ("appIconAlt.png", alt, 36), ("appIconAlt_2x.png", alt, 72),
    ):
        src.resize((size, size), Image.LANCZOS).save(OUT / name, "PNG", optimize=True)
        print(name, size)


if __name__ == "__main__":
    main()
