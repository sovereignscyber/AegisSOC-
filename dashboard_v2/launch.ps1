param(
    [switch]$AllowLiveProvider
)

$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
$credPath = Join-Path $PSScriptRoot 'credentials.json'
$config = Get-Content -LiteralPath $credPath -Raw | ConvertFrom-Json
$env:AEGIS_V2_USERS = ($config.users | ConvertTo-Json -Compress -Depth 5)
foreach ($name in @('AEGIS_SOC_USERS', 'AEGIS_V2_USER', 'AEGIS_V2_PASS',
                    'AEGIS_TRIAGE_USER', 'AEGIS_TRIAGE_PASS')) {
    Remove-Item "Env:\$name" -ErrorAction SilentlyContinue
}

# Only these variable NAMES are read; values are never printed or logged.
$aiNames = @('GEMINI_API_KEY', 'AEGIS_LLM_PROVIDER', 'AEGIS_LLM_CMD',
             'AEGIS_LLM_MODEL', 'AEGIS_LLM_MODELS', 'AEGIS_LLM_BASE',
             'AEGIS_LLM_KEY', 'AEGIS_LLM_TIMEOUT', 'AEGIS_ALLOW_PRODUCTION_AI')
$tiNames = @('VIRUSTOTAL_KEY', 'AEGIS_VT_API_KEY', 'ABUSEIPDB_KEY', 'OTX_KEY')
$wazuhNames = @('AEGIS_WAZUH_API_URL', 'AEGIS_WAZUH_API_USER',
                'AEGIS_WAZUH_API_PASSWORD', 'AEGIS_WAZUH_CA_BUNDLE',
                'AEGIS_WAZUH_TLS_SERVERNAME')
$loadNames = $aiNames + $tiNames + $wazuhNames
$varsPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'conf\vars.env'
if (Test-Path -LiteralPath $varsPath) {
    foreach ($line in (Get-Content -LiteralPath $varsPath)) {
        if ($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$') {
            $key = $matches[1]
            if ($loadNames -notcontains $key) { continue }
            $value = $matches[2].Trim()
            if ($value.Length -ge 2 -and (($value[0] -eq '"' -and $value[$value.Length - 1] -eq '"') -or
                                          ($value[0] -eq "'" -and $value[$value.Length - 1] -eq "'"))) {
                $value = $value.Substring(1, $value.Length - 2).Trim()
            }
            if ($value) { Set-Item -Path "Env:\$key" -Value $value }
        }
    }
}
if ($AllowLiveProvider) { python -m dashboard_v2 --allow-live-provider }
else { python -m dashboard_v2 }
