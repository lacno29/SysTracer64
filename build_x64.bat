@echo off
setlocal enabledelayedexpansion

:: Check if cl.exe is already available in PATH
where cl.exe >nul 2>nul
if %errorlevel%==0 goto :compile

:: Detect Visual Studio installation using vswhere
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
    for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
        if exist "%%i\VC\Auxiliary\Build\vcvars64.bat" (
            call "%%i\VC\Auxiliary\Build\vcvars64.bat"
            goto :compile
        )
    )
)

:: Fallback check for common Visual Studio editions
for %%E in (Community Professional Enterprise BuildTools) do (
    if exist "%ProgramFiles%\Microsoft Visual Studio\2022\%%E\VC\Auxiliary\Build\vcvars64.bat" (
        call "%ProgramFiles%\Microsoft Visual Studio\2022\%%E\VC\Auxiliary\Build\vcvars64.bat"
        goto :compile
    )
    if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\2019\%%E\VC\Auxiliary\Build\vcvars64.bat" (
        call "%ProgramFiles(x86)%\Microsoft Visual Studio\2019\%%E\VC\Auxiliary\Build\vcvars64.bat"
        goto :compile
    )
)

echo [ERROR] Could not find Visual Studio x64 build environment.
echo Please run this script from the "x64 Native Tools Command Prompt for VS" or install Visual Studio with C++.
exit /b 1

:compile
cd /d "%~dp0src"
rc.exe /nologo /fo SysTracer64.res SysTracer64.rc
if errorlevel 1 exit /b 1

cl.exe /nologo /O2 /EHsc /std:c++17 /W3 /Fe:"%~dp0SysTracer64.exe" SysTracer64.cpp SysTracer64.res /link /SUBSYSTEM:WINDOWS
if errorlevel 1 exit /b 1

echo.
echo [SUCCESS] Built "%~dp0SysTracer64.exe"
endlocal
