@echo off
rem Build test_hvsnap.exe (x64). Run from any shell; sets up the VS2026 toolchain.
setlocal
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d "%~dp0"
cl /nologo /EHsc /W4 /WX /O2 /Fe:test_hvsnap.exe test_hvsnap.cpp snapshot.cpp
endlocal
