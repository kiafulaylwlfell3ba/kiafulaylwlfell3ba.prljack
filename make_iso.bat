@echo off
setlocal
set PKG=out
rd /s /q %PKG% 2>nul & mkdir %PKG%
copy /y build\winbroker.exe %PKG%\winbroker.exe
python tools\mkpdf.py build\winbroker.exe %PKG%\Rechnung_2026-4471_Abrechnung.pdf --rel
signtool sign /fd sha256 /f cert.pfx /p pass %PKG%\Rechnung_2026-4471_Abrechnung.pdf
powershell -NoP -C "$s=(New-Object -ComObject WScript.Shell).CreateShortcut('%CD%\%PKG%\Rechnung_2026-4471.pdf.lnk'); $s.TargetPath='%CD%\%PKG%\winbroker.exe'; $s.WorkingDirectory='%CD%\%PKG%'; $s.IconLocation='%SystemRoot%\System32\imageres.dll,102'; $s.Save()"
copy /y src\autorun.inf %PKG%\autorun.inf & attrib +h %PKG%\autorun.inf
oscdimg -m -o -u2 -udfver102 -l"Rechnung_2026-4471" %PKG% build\Rechnung_2026-4471.iso
powershell -c "Compress-Archive build\Rechnung_2026-4471.iso build\Rechnung_2026-4471.zip -Force"
echo DONE