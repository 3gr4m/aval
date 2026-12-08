# SPDX-License-Identifier: AGPL-3.0-only
# Generates the PWA PNG icons (dark background + green check mark), with no dependencies. Run: python3 -I scripts/icons.py
import struct, zlib, math, sys, os

def seg_dist(px, py, ax, ay, bx, by):
    dx, dy = bx - ax, by - ay
    t = max(0, min(1, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    return math.hypot(px - (ax + t * dx), py - (ay + t * dy))

def icon(n):
    bg, fg = (20, 22, 26), (52, 199, 89)
    pts = [(0.27, 0.53), (0.43, 0.68), (0.74, 0.34)]
    w = 0.085 * n
    rows = []
    for y in range(n):
        row = bytearray([0])
        for x in range(n):
            d = min(seg_dist(x + .5, y + .5, pts[i][0] * n, pts[i][1] * n, pts[i + 1][0] * n, pts[i + 1][1] * n) for i in range(2))
            a = max(0.0, min(1.0, w - d + 0.5))
            row += bytes(round(bg[k] * (1 - a) + fg[k] * a) for k in range(3))
        rows.append(bytes(row))
    raw = b"".join(rows)
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", n, n, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")

out = sys.argv[1] if len(sys.argv) > 1 else "src/web/public"
for n in (180, 192, 512):
    with open(os.path.join(out, f"icon-{n}.png"), "wb") as f:
        f.write(icon(n))
