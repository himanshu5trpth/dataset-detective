@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
python "%SCRIPT_DIR%dataset-detective\scripts\datadiff.py" %*
exit /b %ERRORLEVEL%
