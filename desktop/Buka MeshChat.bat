@echo off
cd /d "%~dp0"
start "" "runtime\bin\javaw.exe" -Dmeshchat.home=. -cp "lib\*" com.example.meshchat.desktop.MainKt
