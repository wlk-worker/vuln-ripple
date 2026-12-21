@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "VSDEVCMD=C:\Program Files\Microsoft Visual Studio\18\Community\Common7\Tools\VsDevCmd.bat"
if not exist "%VSDEVCMD%" (
    for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath 2^>nul`) do (
        if exist "%%i\Common7\Tools\VsDevCmd.bat" set "VSDEVCMD=%%i\Common7\Tools\VsDevCmd.bat"
    )
)

if not exist "%VSDEVCMD%" (
    echo [ERROR] Could not locate VsDevCmd.bat. Please install Visual Studio Build Tools with C++.
    exit /b 1
)

call "%VSDEVCMD%" -arch=x64
if errorlevel 1 (
    echo [ERROR] Failed to initialize MSVC x64 developer environment.
    exit /b 1
)

echo [VulnRipple] Configuring CMake...
cmake -B build -S .
if errorlevel 1 (
    echo [ERROR] CMake configure failed.
    exit /b 1
)

echo [VulnRipple] Building Release binaries...
cmake --build build --config Release
if errorlevel 1 (
    echo [ERROR] CMake build failed.
    exit /b 1
)

if not exist "build\Release\vuln_ripple.exe" (
    echo [ERROR] build\Release\vuln_ripple.exe not found after build.
    exit /b 1
)

if not exist "build\Release\libmysql.dll" (
    if exist "C:\Program Files\MySQL\MySQL Server 9.6\lib\libmysql.dll" (
        copy /Y "C:\Program Files\MySQL\MySQL Server 9.6\lib\libmysql.dll" "build\Release\libmysql.dll" >nul
    )
)

echo [VulnRipple] Opening http://127.0.0.1:8080 and starting server...
start "" http://127.0.0.1:8080
"build\Release\vuln_ripple.exe"
