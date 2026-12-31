# Build Negma Injector and assemble a release folder.
# Needs .NET 8 SDK. Run from the repo root in PowerShell.
$ErrorActionPreference = "Stop"
dotnet publish src/NegmaInjector.App -c Release -r win-x64 --self-contained false -o dist/NegmaInjector
Copy-Item README.md, LICENSE, THIRD_PARTY_NOTICES.md dist/NegmaInjector/
Write-Host "Built dist/NegmaInjector. Add sing-box.exe + wintun.dll (see THIRD_PARTY_NOTICES.md) for system-wide mode."
