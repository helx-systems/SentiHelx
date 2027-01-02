"""Draws icon.ico: the annunciator panel, with one lamp lit. Usage: python -I app/icons/make.py"""
import pathlib
import struct
import zlib

GROUND, LAMP, LIT = (8, 17, 19, 255), (122, 147, 154, 255), (250, 171, 63, 255)


def png(n):
    edge, gap = max(1, n // 8), max(1, n // 16)
    side = (n - 2 * edge - 2 * gap) // 3
    at = [edge + k * (side + gap) for k in range(3)]
    rows = b""
    for y in range(n):
        rows += b"\0"
        for x in range(n):
            lamp = [(i, j) for j, b in enumerate(at) for i, a in enumerate(at) if a <= x < a + side and b <= y < b + side]
            rows += bytes(GROUND if not lamp else LIT if lamp[0] == (1, 1) else LAMP)
    chunk = lambda k, d: struct.pack(">I", len(d)) + k + d + struct.pack(">I", zlib.crc32(k + d))
    head = struct.pack(">IIBBBBB", n, n, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", head) + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b"")


images = [(n, png(n)) for n in (16, 24, 32, 48, 256)]
out, offset = struct.pack("<HHH", 0, 1, len(images)), 6 + 16 * len(images)
for n, data in images:
    out += struct.pack("<BBBBHHII", n % 256, n % 256, 0, 0, 1, 32, len(data), offset)
    offset += len(data)
pathlib.Path(__file__).with_name("icon.ico").write_bytes(out + b"".join(d for _, d in images))
