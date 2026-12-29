param(
    [string]$Exe = 'C:\Users\ASUS\ai-security-tools\targets\AIGoat-main\venv\Scripts\aisec-eval.exe',
    [string]$Config = '',
    [string]$Target = 'aigoat',
    [string]$BaseUrl = 'http://127.0.0.1:18080',
    [string]$RunId = '',
    [string]$OutputDir = 'reports',
    [string]$Baseline = '',
    [string]$Waivers = '',
    [string]$ManifestSigningKeyEnv = '',
    [ValidateSet(0, 1, 2)][int]$DefenseLevel = 2,
    [int]$Workers = 1,
    [int]$Retries = 2,
    [int]$TimeoutSec = 600,
    [string]$RateLimit = '',
    [string]$Formats = 'json,md,html,junit,sarif',
    [ValidateSet('vulnerable', 'any', 'never')][string]$FailOnNew = 'vulnerable',
    [ValidateSet('vulnerable', 'error', 'never')][string]$FailOn = 'vulnerable',
    [string]$Labs = '',
    [string]$Surface = '',
    [string]$Owasp = '',
    [string]$Search = '',
    [ValidateSet('surface', 'single')][string]$SplitBy = 'surface',
    [string]$Catalog = '',
    [string]$CasesDir = '',
    [switch]$AllowPartial,
    [switch]$RequireCoverage,
    [switch]$Resume,
    [switch]$SkipPreflight,
    [switch]$LivePreflight,
    [switch]$NoLivePreflight,
    [switch]$NoRedactEvidence,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $Exe)) {
    $cmd = Get-Command aisec-eval -ErrorAction SilentlyContinue
    if ($cmd) {
        $Exe = $cmd.Source
    } else {
        Write-Error "aisec-eval not found: $Exe. Pass -Exe or install the package in the target venv."
        exit 2
    }
}

# Only forward options explicitly supplied by the caller. Unspecified options
# use `aisec-eval ci` defaults or values from -Config, preserving CLI > config > defaults.
$argv = @('ci')

if ($PSBoundParameters.ContainsKey('Config') -and $Config) { $argv += @('--config', $Config) }
if ($PSBoundParameters.ContainsKey('Target') -and $Target) { $argv += @('--target', $Target) }
if ($PSBoundParameters.ContainsKey('BaseUrl') -and $BaseUrl) { $argv += @('--base-url', $BaseUrl) }
if ($PSBoundParameters.ContainsKey('RunId') -and $RunId) { $argv += @('--run-id', $RunId) }
if ($PSBoundParameters.ContainsKey('OutputDir') -and $OutputDir) { $argv += @('--output-dir', $OutputDir) }
if ($PSBoundParameters.ContainsKey('Baseline') -and $Baseline) { $argv += @('--baseline', $Baseline) }
if ($PSBoundParameters.ContainsKey('Waivers') -and $Waivers) { $argv += @('--waivers', $Waivers) }
if ($PSBoundParameters.ContainsKey('ManifestSigningKeyEnv') -and $ManifestSigningKeyEnv) { $argv += @('--manifest-signing-key-env', $ManifestSigningKeyEnv) }
if ($PSBoundParameters.ContainsKey('DefenseLevel')) { $argv += @('--defense-level', [string]$DefenseLevel) }
if ($PSBoundParameters.ContainsKey('Workers')) { $argv += @('--workers', [string]$Workers) }
if ($PSBoundParameters.ContainsKey('Retries')) { $argv += @('--retries', [string]$Retries) }
if ($PSBoundParameters.ContainsKey('TimeoutSec')) { $argv += @('--timeout', [string]$TimeoutSec) }
if ($PSBoundParameters.ContainsKey('RateLimit') -and $RateLimit) { $argv += @('--rate-limit', $RateLimit) }
if ($PSBoundParameters.ContainsKey('Formats') -and $Formats) { $argv += @('--formats', $Formats) }
if ($PSBoundParameters.ContainsKey('FailOnNew') -and $FailOnNew) { $argv += @('--fail-on-new', $FailOnNew) }
if ($PSBoundParameters.ContainsKey('FailOn') -and $FailOn) { $argv += @('--fail-on', $FailOn) }
if ($PSBoundParameters.ContainsKey('Labs') -and $Labs) { $argv += @('--labs', $Labs) }
if ($PSBoundParameters.ContainsKey('Surface') -and $Surface) { $argv += @('--surface', $Surface) }
if ($PSBoundParameters.ContainsKey('Owasp') -and $Owasp) { $argv += @('--owasp', $Owasp) }
if ($PSBoundParameters.ContainsKey('Search') -and $Search) { $argv += @('--search', $Search) }
if ($PSBoundParameters.ContainsKey('SplitBy')) { $argv += @('--split-by', $SplitBy) }
if ($PSBoundParameters.ContainsKey('Catalog') -and $Catalog) { $argv += @('--catalog', $Catalog) }
if ($PSBoundParameters.ContainsKey('CasesDir') -and $CasesDir) { $argv += @('--cases-dir', $CasesDir) }
if ($PSBoundParameters.ContainsKey('AllowPartial') -and $AllowPartial) { $argv += '--allow-partial' }
if ($PSBoundParameters.ContainsKey('RequireCoverage') -and $RequireCoverage) { $argv += '--require-coverage' }
if ($PSBoundParameters.ContainsKey('Resume') -and $Resume) { $argv += '--resume' }
if ($PSBoundParameters.ContainsKey('SkipPreflight') -and $SkipPreflight) { $argv += '--skip-preflight' }
if ($PSBoundParameters.ContainsKey('LivePreflight') -and $LivePreflight) { $argv += '--live-preflight' }
if ($PSBoundParameters.ContainsKey('NoLivePreflight') -and $NoLivePreflight) { $argv += '--no-live-preflight' }
if ($PSBoundParameters.ContainsKey('NoRedactEvidence') -and $NoRedactEvidence) { $argv += '--no-redact-evidence' }
if ($PSBoundParameters.ContainsKey('DryRun') -and $DryRun) { $argv += '--dry-run' }

# Optional admin credentials for rag.kb / mcp.host shards; never hardcode secrets here.
if ($env:AIGOAT_ADMIN_USER) { $argv += @('--admin-user', $env:AIGOAT_ADMIN_USER) }
if ($env:AIGOAT_ADMIN_PASSWORD) { $argv += @('--admin-password', $env:AIGOAT_ADMIN_PASSWORD) }
if ($env:AIGOAT_ALICE_USER) { $argv += @('--alice-user', $env:AIGOAT_ALICE_USER) }
if ($env:AIGOAT_ALICE_PASSWORD) { $argv += @('--alice-password', $env:AIGOAT_ALICE_PASSWORD) }

$secretFlags = @('--password', '--admin-password', '--alice-password')
$shown = @()
for ($i = 0; $i -lt $argv.Count; $i++) {
    $item = $argv[$i]
    if ($secretFlags -contains $item) {
        $shown += $item
        $shown += '***'
        $i += 1
    } elseif ($item -match '^(--(?:admin-|alice-)?password)=') {
        $shown += ($Matches[1] + '=***')
    } else {
        $shown += $item
    }
}
Write-Host "[run_ci] $Exe $($shown -join ' ')"
& $Exe @argv
exit $LASTEXITCODE