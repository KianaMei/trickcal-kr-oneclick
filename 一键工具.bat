@echo off
chcp 65001 >nul
setlocal enabledelayedexpansion
cd /d "%~dp0"

set "PY=python"
where python >nul 2>&1 || (
    if exist "C:\Users\%USERNAME%\anaconda3\python.exe" set "PY=C:\Users\%USERNAME%\anaconda3\python.exe"
)

:menu
cls
echo ============================================================
echo   Trickcal: Revive (韩服) 一键汉化更新与安装工具 (1.6.91 ~ 10704+)
echo ============================================================
echo.
echo   [1] 游戏更新后：一键提取新密钥 + 重建汉化包 + 自动安装到手机
echo   [2] 游戏更新后：仅提取新密钥 + 重建汉化包（不安装，导出新增未翻文本）
echo   [3] 填入新增翻译后：使用 custom_extra.tsv 重新打包并安装
echo   [4] 将 output\Packages 补丁安装到手机（自动先备份原版）
echo   [5] 一键还原手机原版文件（回滚最近一次备份）
echo   [6] 对当前 output\Packages 补丁做全量完整性体检
echo   [0] 退出
echo.
echo   提示：选 [1]/[2] 前请先把游戏更新到最新并进到主界面，保持游戏运行不要关闭；
echo         新版密钥要从运行中的游戏进程读取（需要 root），安装前会自动结束游戏。
set /p "ch=请输入序号并回车: "

if "%ch%"=="1" goto opt1
if "%ch%"=="2" goto opt2
if "%ch%"=="3" goto opt3
if "%ch%"=="4" goto opt4
if "%ch%"=="5" goto opt5
if "%ch%"=="6" goto opt6
if "%ch%"=="0" exit /b 0
goto menu

:opt1
echo.
"%PY%" trickcal_tool.py auto-update --install
pause
goto menu

:opt2
echo.
"%PY%" trickcal_tool.py auto-update
pause
goto menu

:opt3
echo.
if not exist "custom_extra.tsv" (
    echo [提示] 请先把 output\untranslated_ui.tsv 或 untranslated_story.tsv 填好中文并另存为 custom_extra.tsv
    pause
    goto menu
)
"%PY%" trickcal_tool.py build --orig-table "work_pull\orig_table" --extra "custom_extra.tsv"
if %errorlevel%==0 (
    "%PY%" trickcal_tool.py install --packages "output\Packages"
)
pause
goto menu

:opt4
echo.
"%PY%" trickcal_tool.py install --packages "output\Packages"
pause
goto menu

:opt5
echo.
"%PY%" trickcal_tool.py restore
pause
goto menu

:opt6
echo.
"%PY%" trickcal_tool.py audit --packages "output\Packages"
pause
goto menu
