@echo off
rem One-step start for Windows. Note: key-file permission checks only work on Mac/Linux.
cd /d %~dp0
if not exist .venv python -m venv .venv
call .venv\Scripts\activate.bat
pip install -q -r requirements.txt
python -m vsocial ui %*
