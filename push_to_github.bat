@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

echo ==================================================
echo   TamperAudit - GitHub Push ^& APK Build Trigger
echo ==================================================
echo.

where git >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Git is not installed or not in PATH.
    echo Install Git from https://git-scm.com/download/win and try again.
    pause
    exit /b 1
)

if not exist ".git" (
    echo [INFO] Initializing new Git repository in "%CD%"...
    git init
    if errorlevel 1 (
        echo [ERROR] Failed to initialize Git repository.
        pause
        exit /b 1
    )
)

git branch -M main

for /f "delims=" %%i in ('git config user.name 2^>nul') do set "GIT_USER=%%i"
if not defined GIT_USER (
    set /p "GIT_USER=Enter your Git user.name: "
    if not defined GIT_USER (
        echo [ERROR] user.name cannot be empty.
        pause
        exit /b 1
    )
    git config user.name "!GIT_USER!"
)

for /f "delims=" %%i in ('git config user.email 2^>nul') do set "GIT_EMAIL=%%i"
if not defined GIT_EMAIL (
    set /p "GIT_EMAIL=Enter your Git user.email: "
    if not defined GIT_EMAIL (
        echo [ERROR] user.email cannot be empty.
        pause
        exit /b 1
    )
    git config user.email "!GIT_EMAIL!"
)

set "REMOTE_URL="
for /f "delims=" %%i in ('git remote get-url origin 2^>nul') do set "REMOTE_URL=%%i"

if not defined REMOTE_URL (
    echo [INFO] No 'origin' remote configured yet.
    echo Example: https://github.com/YOUR_USERNAME/TamperAudit.git
    set /p "REMOTE_URL=Enter GitHub repository URL: "
    if not defined REMOTE_URL (
        echo [ERROR] Repository URL cannot be empty.
        pause
        exit /b 1
    )
    git remote add origin "!REMOTE_URL!"
    if errorlevel 1 (
        echo [ERROR] Failed to add remote origin.
        pause
        exit /b 1
    )
) else (
    echo [INFO] Current origin remote: !REMOTE_URL!
)

echo.
echo [INFO] Staging files...
git add -A
git status --short
echo.

git diff --cached --quiet
if errorlevel 1 (
    set "COMMIT_MSG="
    set /p "COMMIT_MSG=Commit message [Update TamperAudit]: "
    if not defined COMMIT_MSG set "COMMIT_MSG=Update TamperAudit"
    git commit -m "!COMMIT_MSG!"
    if errorlevel 1 (
        echo [ERROR] Commit failed.
        pause
        exit /b 1
    )
) else (
    echo [INFO] No new changes to commit.
)

echo.
echo [INFO] Pushing branch 'main' to origin...
git push -u origin main
if errorlevel 1 (
    echo.
    echo [ERROR] Push failed. Make sure the GitHub repo exists and you are authenticated.
    echo Tip: If the remote has an initial README/license commit, run:
    echo      git pull --rebase origin main
    pause
    exit /b 1
)

echo.
echo ==================================================
echo   Push successful!
echo   GitHub Actions is now building your APK.
echo   Check the Actions tab in your GitHub repository
echo   to download 'TamperAudit-debug-apk'.
echo ==================================================
pause
