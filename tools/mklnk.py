#!/usr/bin/env python3
# Minimal MS-SHLLINK writer: python tools/mklnk.py <out.lnk> <relative target> <working dir>
import struct, sys, uuid

out, target, workdir = sys.argv[1:4]
HDR = 0x4C
CLSID = uuid.UUID("00021401-0000-0000-C000-000000000046").bytes_le
F_REL, F_WD, F_ICON, F_UNI = 0x08, 0x10, 0x40, 0x80
ICON = r"%SystemRoot%\System32\imageres.dll"

def s(t):
    b = t.encode("utf-16-le")
    return struct.pack("<H", len(b) // 2) + b

b = bytearray()
b += struct.pack("<I", HDR) + CLSID
b += struct.pack("<I", F_REL | F_WD | F_ICON | F_UNI)
b += struct.pack("<I", 0x20)   # FILE_ATTRIBUTE_ARCHIVE
b += struct.pack("<QQQ", 0, 0, 0)
b += struct.pack("<I", 0)      # FileSize
b += struct.pack("<I", 102)    # IconIndex
b += struct.pack("<I", 1)      # SW_SHOWNORMAL
b += struct.pack("<HHI", 0, 0, 0)
assert len(b) == HDR, len(b)
b += s(target) + s(workdir) + s(ICON)
b += struct.pack("<I", 0)      # TerminalBlock
open(out, "wb").write(bytes(b))
print("wrote", out, len(b))
