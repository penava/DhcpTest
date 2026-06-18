@echo off
setlocal

where cl >nul 2>nul
if errorlevel 1 (
    call :load_vcvars
)

where cl >nul 2>nul
if errorlevel 1 (
    echo MSVC cl.exe was not found.
    echo Install "Desktop development with C++" in Visual Studio Installer.
    exit /b 1
)

echo #include ^<winsock2.h^> > "%TEMP%\dhcptest_sdk_check.cpp"
cl /nologo /c "%TEMP%\dhcptest_sdk_check.cpp" /Fo"%TEMP%\dhcptest_sdk_check.obj" >nul 2>nul
if errorlevel 1 (
    call :load_vcvars
    cl /nologo /c "%TEMP%\dhcptest_sdk_check.cpp" /Fo"%TEMP%\dhcptest_sdk_check.obj" >nul 2>nul
    if errorlevel 1 (
        echo Windows SDK headers were not found by cl.exe.
        echo Install a Windows 10 or Windows 11 SDK in Visual Studio Installer,
        echo then run this from "x64 Native Tools Command Prompt for VS" or rerun build.bat.
        del "%TEMP%\dhcptest_sdk_check.cpp" >nul 2>nul
        exit /b 1
    )
)
del "%TEMP%\dhcptest_sdk_check.cpp" "%TEMP%\dhcptest_sdk_check.obj" >nul 2>nul

cl /std:c++17 /EHsc /O2 /W4 main.cpp ws2_32.lib iphlpapi.lib /Fe:dhcptest.exe
exit /b %errorlevel%

:load_vcvars
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
    for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
        if exist "%%i\VC\Auxiliary\Build\vcvars64.bat" (
            call "%%i\VC\Auxiliary\Build\vcvars64.bat"
            exit /b 0
        )
    )
)
exit /b 1
