@echo off
setlocal
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
if errorlevel 1 (
  echo [!] vcvars64.bat not found
  exit /b 1
)
cd /d "%~dp0"
if not exist build mkdir build

set KD=kd\intel_driver.cpp kd\service.cpp kd\portable_executable.cpp kd\utils.cpp
set CFLAGS=/nologo /std:c++17 /EHsc /O2 /DUNICODE /D_UNICODE /W3 /I src /I kd\include /I kd
set LFLAGS=/link /MACHINE:X64 /SUBSYSTEM:CONSOLE ntdll.lib advapi32.lib comdlg32.lib shell32.lib user32.lib ole32.lib

echo [*] Building jarosVMan_cli.exe (CLI)
cl %CFLAGS% src\main.cpp src\manual_map.cpp src\ac_bypass.cpp %KD% /Fe:build\jarosVMan_cli.exe /Fo:build\ %LFLAGS%
if errorlevel 1 exit /b 1

echo [*] Building jarosVMan.exe (launcher)
cl %CFLAGS% src\launcher.cpp src\manual_map.cpp src\ac_bypass.cpp %KD% /Fe:build\jarosVMan.exe /Fo:build\ %LFLAGS%
if errorlevel 1 exit /b 1

echo [+] Built:
echo     build\jarosVMan_cli.exe
echo     build\jarosVMan.exe
