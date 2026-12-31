# Verify local and GitHub synchronization after pushing.
# Run from the project root:
#   powershell -ExecutionPolicy Bypass -File .\scripts\verify-github-sync.ps1

$ErrorActionPreference = 'Stop'
$RepoUrl = 'https://github.com/1ouxilisi/ai-security-eval.git'
$Branch = 'main'

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw 'Git was not found in PATH.'
}

if (-not (Test-Path -LiteralPath '.git')) {
    throw 'This script must be run from the repository root containing .git.'
}

Write-Host '[1/6] Checking working tree...'
$status = git status --porcelain
if ($status) {
    Write-Warning 'There are uncommitted changes:'
    $status | ForEach-Object { Write-Host "  $_" }
} else {
    Write-Host 'Working tree is clean.'
}

Write-Host '[2/6] Checking remote...'
$remote = git remote get-url origin 2>$null
if ($LASTEXITCODE -ne 0) {
    throw 'origin remote is not configured.'
}
if ($remote -ne $RepoUrl) {
    Write-Warning "origin is $remote; expected $RepoUrl"
}

Write-Host '[3/6] Fetching remote refs...'
git fetch origin --tags
if ($LASTEXITCODE -ne 0) {
    throw 'git fetch failed.'
}

Write-Host '[4/6] Comparing local and remote main...'
$localHead = (git rev-parse $Branch).Trim()
$remoteHead = (git rev-parse "origin/$Branch").Trim()
Write-Host "local  $Branch : $localHead"
Write-Host "remote $Branch : $remoteHead"
if ($localHead -ne $remoteHead) {
    Write-Warning 'Local and remote main differ. Run git status and inspect ahead/behind counts.'
}

Write-Host '[5/6] Comparing tags...'
$localTags = @(git tag --list | Sort-Object)
$remoteTags = @(git ls-remote --tags origin | ForEach-Object { ($_ -split 'refs/tags/')[1] -replace '\^\{\}$','' } | Sort-Object -Unique)
Write-Host "local tags: $($localTags.Count)"
Write-Host "remote tags: $($remoteTags.Count)"
$missing = $localTags | Where-Object { $_ -notin $remoteTags }
if ($missing) {
    Write-Warning 'Tags missing on remote:'
    $missing | ForEach-Object { Write-Host "  $_" }
} else {
    Write-Host 'All local tags exist on remote.'
}

Write-Host '[6/6] Checking required skeleton files...'
$required = @(
    'README.md',
    'LICENSE',
    '.gitignore',
    'RELEASE_NOTES_v0.56.0.md',
    '.github/ISSUE_TEMPLATE/bug_report.yml',
    '.github/ISSUE_TEMPLATE/evaluation_report.yml',
    '.github/pull_request_template.md',
    'scripts/sync-local-to-github.ps1',
    'scripts/verify-github-sync.ps1'
)
foreach ($file in $required) {
    if (Test-Path -LiteralPath $file) {
        Write-Host "  OK  $file"
    } else {
        Write-Warning "MISSING $file"
    }
}

Write-Host 'Verification complete.'
