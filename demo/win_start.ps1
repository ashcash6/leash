# Leash demo launcher for Windows (PowerShell). Run from the repo folder:  powershell -ExecutionPolicy Bypass -File demo\win_start.ps1
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
  Write-Host "Installing uv..."
  powershell -ExecutionPolicy Bypass -c "irm https://astral.sh/uv/install.ps1 | iex"
  $env:Path = "$env:USERPROFILE\.local\bin;$env:Path"
}
if (-not (Test-Path .venv)) { uv venv --python 3.12 .venv }
$py = Join-Path (Get-Location) ".venv\Scripts\python.exe"
uv pip install --python $py -e ".[demo]"
New-Item -ItemType Directory -Force demo\logs | Out-Null
if (-not (Test-Path demo\data\crm.db)) { & $py demo\seed.py }
(Get-Content leash\examples\leash.ketch.yaml) | Set-Content demo\logs\leash.demo.yaml
$env:PYTHONIOENCODING = "utf-8"
Start-Process -FilePath $py -ArgumentList "demo\hub.py","--host","127.0.0.1","--port","8700" -WindowStyle Minimized -RedirectStandardOutput demo\logs\hub.log -RedirectStandardError demo\logs\hub.err
Start-Process -FilePath $py -ArgumentList "demo\crm_server.py","--host","127.0.0.1","--port","8701" -WindowStyle Minimized -RedirectStandardOutput demo\logs\crm.log -RedirectStandardError demo\logs\crm.err
Start-Sleep -Seconds 4
Start-Process -FilePath $py -ArgumentList "-m","leash","run","-c","demo\logs\leash.demo.yaml","--host","127.0.0.1","--port","8702" -WindowStyle Minimized -RedirectStandardOutput demo\logs\leash.log -RedirectStandardError demo\logs\leash.err
Write-Host "Starting services..."
foreach ($u in "http://localhost:8700/","http://localhost:8702/leash/api/health") {
  for ($i=0; $i -lt 60; $i++) { try { Invoke-WebRequest -UseBasicParsing $u -TimeoutSec 2 | Out-Null; break } catch { Start-Sleep 1 } }
}
& $py demo\demo.py --only 0 --auto --scripted | Out-Null
Start-Process "http://localhost:8700/demo"
Write-Host "Demo is running: http://localhost:8700/demo   (click Reset, then 1, 2, 3, then Approve 11)"
