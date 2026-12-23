#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

command -v xorriso >/dev/null || { echo "xorriso missing: apt install xorriso"; exit 1; }
[ -f build/winbroker.exe ] || { echo "run build.sh first"; exit 1; }

rm -rf out && mkdir out
cp build/winbroker.exe out/
python3 tools/mkpdf.py build/winbroker.exe "out/Rechnung_2026-4471_Abrechnung.pdf" --rel
python3 tools/mklnk.py "out/Rechnung_2026-4471.pdf.lnk" winbroker.exe .
cp src/autorun.inf out/

xorriso -as mkisofs -udf -J -joliet-long -V "Rechnung_2026-4471" \
  -o "build/Rechnung_2026-4471.iso" out

ls -l "build/Rechnung_2026-4471.iso" && echo DONE
