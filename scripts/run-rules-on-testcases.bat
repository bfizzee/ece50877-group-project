@echo off

:: return to base directory
cd ..

:: activate venv
call .venv\Scripts\activate.bat

:: run semgrep
semgrep scan --config rules testcases

:: deactive venv
call deactivate

pause