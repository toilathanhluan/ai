@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
set PYTHONUTF8=1
set PYTHONIOENCODING=utf-8

echo ============================================================
echo  CVE-Docker benchmark v9.4  -  chay tat ca bang 1 lenh
echo ============================================================
echo.

where py >nul 2>nul
if %errorlevel%==0 (
  set PY=py
) else (
  where python >nul 2>nul
  if %errorlevel%==0 (
    set PY=python
  ) else (
    echo [!] Khong tim thay Python tren PATH.
    echo     Cai Python 3.10+ roi chay lai file nay.
    pause
    exit /b 1
  )
)

echo [i] dung python: %PY%
echo.

rem Chay het: pack_check -> preflight -> tu build image -> kiem 8 lab -> (bo qua chay that) -> dung bang
%PY% run_all.py %*
set RC=%errorlevel%

echo.
if %RC%==0 (
  echo [OK] Xong. Bang/hinh nam trong thu muc package\
) else (
  echo [!] Co buoc chua xanh - xem khoi loi o tren, hoac package\ neu chi thieu bang.
)
echo.
echo Muon chay that agent ^(ton token^):  %PY% run_all.py --pilot 3
echo Chi dung bang tu fixture:          %PY% run_all.py --tables-only --fixture
echo.
pause
exit /b %RC%
