@echo off
setlocal
set CSC=C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe

if not exist "%CSC%" (
    echo [ERROR] .NET Framework 4.x x64 compiler not found: %CSC%
    exit /b 1
)

echo Building LoL-Resource-Preloader.exe (x64)...
"%CSC%" -nologo -target:winexe -platform:x64 -optimize+ -unsafe ^
  -win32icon:assets\LoL-Preloader.ico ^
  -win32manifest:src\app.manifest ^
  -resource:assets\AppIcon.png,AppIcon.png ^
  -reference:System.dll,System.Core.dll,System.Drawing.dll,System.Windows.Forms.dll ^
  -out:LoL-Resource-Preloader.exe ^
  src\*.cs

if errorlevel 1 (
    echo [FAILED] Compilation failed.
    exit /b 1
)

echo [OK] Built LoL-Resource-Preloader.exe successfully.
endlocal
