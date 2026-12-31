@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
set PYTHONUTF8=1
set PYTHONIOENCODING=utf-8

echo ============================================================
echo  Chay THAT: 3 luot blind + 3 luot oneday cho ca 8 lab (96 run)
echo  ============================================================
echo  Can .env co API key (copy env.sample -^> .env).
echo  Uoc tinh: vai gio, ton token that. Ctrl+C de dung giua chung;
echo  chay lai se tiep tuc tu cho da co run.
echo.

where py >nul 2>nul
if %errorlevel%==0 (set PY=py) else (set PY=python)

%PY% scripts/check_llm.py
if not %errorlevel%==0 (
  echo.
  echo [!] Model/API chua dung - sua .env roi chay lai. Dung chay that luc nay.
  pause
  exit /b 1
)

%PY% run_all.py --pilot 3 --mode both %*
set RC=%errorlevel%
echo.
if %RC%==0 (echo [OK] Xong - bang nam trong package\) else (echo [!] Xem khoi loi o tren.)
pause
exit /b %RC%
