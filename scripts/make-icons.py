"""Builds the app icons from the Q2 monogram (assets/branding/q2-monogram.png).

The monogram is black on transparent, which vanishes on a dark taskbar, so
the app icon puts it in the UI text colour on a rounded tile in the UI dark
background colour (theme.rs), legible on light and dark taskbars alike.

Outputs (assets/branding/):
  q2route-app.ico        exe + installer icon, 16..256 px
  q2route-app.png        256 px preview
  q2route-app-256.rgba   raw RGBA for the egui window/taskbar icon
  q2route.rc / .res      icon resource linked into both executables

Run: python scripts/make-icons.py   (needs Pillow; rc.exe from the
Windows SDK for the .res). Re-run only when the monogram changes.
"""

import glob
import os
import subprocess
import sys

from PIL import Image, ImageDraw

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "assets", "branding")
TILE = (0x10, 0x15, 0x1D, 255)  # theme dark `background`
MARK = (0xED, 0xF2, 0xF7)  # theme dark `text`
SIZES = [16, 20, 24, 32, 40, 48, 64, 128, 256]
SS = 4  # supersampling for the tile edge


def tile(size: int) -> Image.Image:
    mono = Image.open(os.path.join(OUT, "q2-monogram.png")).convert("RGBA")
    # Trim to the drawn mark so its scale is exact.
    mark = mono.crop(mono.getchannel("A").getbbox())
    # Small icons get a larger mark and tighter corners to stay legible.
    fill = 0.84 if size <= 24 else 0.76
    radius = 0.16 if size <= 24 else 0.22
    big = size * SS
    img = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    ImageDraw.Draw(img).rounded_rectangle(
        (0, 0, big - 1, big - 1), radius=int(big * radius), fill=TILE
    )
    side = int(big * fill)
    scale = side / max(mark.size)
    w, h = round(mark.width * scale), round(mark.height * scale)
    alpha = mark.getchannel("A").resize((w, h), Image.LANCZOS)
    glyph = Image.new("RGBA", (w, h), MARK + (0,))
    glyph.putalpha(alpha)
    img.alpha_composite(glyph, ((big - w) // 2, (big - h) // 2))
    return img.resize((size, size), Image.LANCZOS)


def find_rc() -> str | None:
    hits = glob.glob(r"C:\Program Files (x86)\Windows Kits\10\bin\*\x64\rc.exe")
    return sorted(hits)[-1] if hits else None


def main() -> int:
    frames = [tile(s) for s in SIZES]
    big = frames[-1]
    big.save(os.path.join(OUT, "q2route-app.png"))
    big.save(
        os.path.join(OUT, "q2route-app.ico"),
        sizes=[(s, s) for s in SIZES],
        append_images=frames[:-1],
    )
    with open(os.path.join(OUT, "q2route-app-256.rgba"), "wb") as f:
        f.write(big.tobytes())
    rc_src = os.path.join(OUT, "q2route.rc")
    with open(rc_src, "w", encoding="ascii", newline="\r\n") as f:
        f.write("1 ICON \"q2route-app.ico\"\n")
    rc = find_rc()
    if rc is None:
        print("rc.exe not found; q2route.res not rebuilt", file=sys.stderr)
        return 1
    subprocess.run([rc, "/nologo", "/fo", "q2route.res", "q2route.rc"], cwd=OUT, check=True)
    print("icons written to", OUT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
