@echo off
REM Q-Revive: build the demo and publish it on Vercel (static replay mode, no backend needed).
REM First run: Vercel asks you to log in in your browser. Afterwards it prints the live URL.
cd /d "%~dp0frontend"
echo Installing frontend packages...
call npm install
if errorlevel 1 goto fail
echo Deploying to Vercel...
call npx vercel@latest deploy --prod --yes
if errorlevel 1 goto fail
echo.
echo Done. Copy the "Production" URL above and send it to Claude.
pause
exit /b 0
:fail
echo.
echo Something failed. Copy the messages above and send them to Claude.
pause
exit /b 1
