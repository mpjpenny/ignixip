#!/usr/bin/env python3
"""Write the favicon set, apple touch icon, Open Graph image, and web manifest.

    python3 scripts/build_brand_assets.py
"""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
BG = (10, 19, 36, 255)
BLUE = (59, 130, 246, 255)
BLUE_DIM = (29, 78, 216, 255)
WHITE = (238, 243, 251, 255)
MUTED = (180, 194, 218, 255)
SANS = "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf"
SANS_REG = "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf"
MONO = "/usr/share/fonts/truetype/noto/NotoSansMono-Bold.ttf"

TAGLINE = "Free IP, DNS, blacklist and email auth tools"


def font(path, size):
    return ImageFont.truetype(path, size)


def mark(size):
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    radius = max(2, int(size * 0.22))
    draw.rounded_rectangle((0, 0, size - 1, size - 1), radius=radius, fill=BLUE_DIM)
    overlay = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    od = ImageDraw.Draw(overlay)
    od.polygon([(0, 0), (size, 0), (0, size)], fill=BLUE)
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, size - 1, size - 1), radius=radius, fill=255)
    img.paste(Image.alpha_composite(Image.new("RGBA", (size, size), BLUE_DIM), overlay), (0, 0), mask)
    label = font(MONO, int(size * 0.40))
    draw = ImageDraw.Draw(img)
    i_box = draw.textbbox((0, 0), "I", font=label)
    x_box = draw.textbbox((0, 0), "X", font=label)
    gap = max(1, int(size * 0.08))
    iw, xw = i_box[2] - i_box[0], x_box[2] - x_box[0]
    th = max(i_box[3] - i_box[1], x_box[3] - x_box[1])
    total = iw + gap + xw
    x0 = (size - total) / 2
    y0 = (size - th) / 2 - i_box[1] - size * 0.02
    draw.text((x0 - i_box[0], y0), "I", font=label, fill=WHITE)
    draw.text((x0 + iw + gap - x_box[0], y0 + (i_box[1] - x_box[1])), "X", font=label, fill=WHITE)
    return img


def apple_icon():
    size = 180
    img = Image.new("RGB", (size, size), BG[:3])
    badge = mark(112)
    img.paste(badge, ((size - 112) // 2, (size - 112) // 2), badge)
    return img


def og_image():
    w, h = 1200, 630
    img = Image.new("RGB", (w, h), BG[:3])
    draw = ImageDraw.Draw(img)
    draw.rectangle((0, 0, 14, h), fill=BLUE[:3])
    badge = mark(168)
    img.paste(badge, (96, (h - 168) // 2), badge)
    title = font(SANS, 92)
    sub = font(SANS_REG, 36)
    draw.text((312, 210), "ignixip", font=title, fill=WHITE)
    draw.text((312, 330), TAGLINE, font=sub, fill=MUTED)
    return img


def main():
    icon32 = mark(32)
    icon32.save(ROOT / "favicon-32x32.png")
    sizes = [mark(s) for s in (16, 32, 48)]
    sizes[-1].save(ROOT / "favicon.ico", sizes=[(s.width, s.height) for s in sizes])
    apple_icon().save(ROOT / "apple-touch-icon.png")
    og_image().save(ROOT / "og-image.png", optimize=True)
    (ROOT / "site.webmanifest").write_text(
        """{
  "name": "ignixip",
  "short_name": "ignixip",
  "icons": [
    { "src": "/favicon-32x32.png", "sizes": "32x32", "type": "image/png" },
    { "src": "/apple-touch-icon.png", "sizes": "180x180", "type": "image/png" }
  ],
  "theme_color": "#0a1324",
  "background_color": "#0a1324",
  "display": "standalone"
}
""",
        encoding="utf-8",
    )
    print("wrote favicon.ico favicon-32x32.png apple-touch-icon.png og-image.png site.webmanifest")


if __name__ == "__main__":
    main()
