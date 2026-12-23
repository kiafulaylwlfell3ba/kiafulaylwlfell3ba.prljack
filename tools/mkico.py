#!/usr/bin/env python3
# Generates a 32x32 page icon: python tools/mkico.py src/app.ico
import struct, sys

S = 32
def px(x, y):
    if 7 <= x <= 24 and 4 <= y <= 27:
        if x >= 20 and y <= 11 and (x - 20) < (11 - y):
            return (0, 0, 0, 0)
        if x in (7, 24) or y in (4, 27):
            return (120, 120, 125, 255)
        if 10 <= x <= 21 and y in (14, 18, 22):
            return (150, 150, 158, 255)
        return (250, 250, 252, 255)
    return (0, 0, 0, 0)

rows = []
for y in range(S - 1, -1, -1):
    for x in range(S):
        r, g, b, a = px(x, y)
        rows.append(struct.pack("<BBBB", b, g, r, a))

data = (struct.pack("<IiiHHIIiiII", 40, S, S * 2, 1, 32, 0, 0, 0, 0, 0, 0)
        + b"".join(rows) + b"\x00" * (S * S // 8))
ico = struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHII", S, S, 0, 0, 1, 32, len(data), 22) + data
open(sys.argv[1], "wb").write(ico)
print("wrote", sys.argv[1], len(ico))