"""Build SecurityCheck.exe (the desktop app) with PyInstaller.

    python -m pip install pyinstaller      (once; build tool only, not used by the scanner itself)
    python build_exe.py

Result: dist/SecurityCheck.exe, one file that runs on Windows without Python installed.

Flags explained:
  --onefile    pack everything into a single .exe (it unpacks to a temp folder when started,
               so the first launch takes a few seconds)
  --windowed   no black console window behind the app
  --name       the .exe's file name
"""
import subprocess
import sys

subprocess.run([sys.executable, "-m", "PyInstaller", "--onefile", "--windowed", "--noconfirm",
                "--name", "SecurityCheck", "app.py"], check=True)
print("\nBuilt dist/SecurityCheck.exe")
