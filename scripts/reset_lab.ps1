# Reset the PatchZero target lab SQLite database and sample files (Windows PowerShell)
$ErrorActionPreference = "Stop"
python -m app.target_lab.reset @args
