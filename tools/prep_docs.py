"""One-off: prepare the two pictures for the repository README."""

from pathlib import Path
from PIL import Image

ROOT = Path(r"C:\Users\ASUS\OneDrive\Documents\MiniMax\CTF\raijin-site")
DOCS = ROOT / "docs"
DOCS.mkdir(exist_ok=True)

SRC = Path(r"C:\Users\ASUS\.minimax\v2\assets\2026\12\11")

jobs = [
    (SRC / "01-03-05-050-asset_20261211-010305-050_536bab00fb30_44a246fd-image.png",
     DOCS / "raijin-ctf-logo.png", 480),
    (SRC / "01-03-05-016-asset_20261211-010305-016_e9fbd5bbcc36_8ed4df9b-image.png",
     DOCS / "scoreboard.png", 1600),
]

for src, dst, width in jobs:
    im = Image.open(src).convert("RGBA")
    if im.width > width:
        height = round(im.height * (width / im.width))
        im = im.resize((width, height), Image.LANCZOS)
    im.save(dst, "PNG", optimize=True)
    print(f"{dst.name}: {im.width}x{im.height}, {dst.stat().st_size // 1024} KB")
