$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "Checking TShark..."
$tshark = "C:\Program Files\Wireshark\tshark.exe"
if (-not (Test-Path $tshark)) {
    throw "TShark not found at $tshark. Install Wireshark with TShark and Npcap."
}

Write-Host "Creating virtual environment..."
if (-not (Test-Path ".venv")) {
    py -3 -m venv .venv
}
& ".\.venv\Scripts\python.exe" -m pip install --upgrade pip
& ".\.venv\Scripts\python.exe" -m pip install -r requirements.txt

if (-not $env:PLC_IDS_HEC_TOKEN) {
    $secure = Read-Host "Enter the NEW Splunk HEC token (input is visible in this prompt)" 
    $env:PLC_IDS_HEC_TOKEN = $secure
}

Write-Host "Starting PLC S7 IDS. Run this PowerShell as Administrator."
& ".\.venv\Scripts\python.exe" main.py --config config.json
