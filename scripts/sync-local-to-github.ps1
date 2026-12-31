# Sync the local ai-security-eval repository to GitHub.
# Run from the project root:
#   powershell -ExecutionPolicy Bypass -File .\scripts\sync-local-to-github.ps1

$ErrorActionPreference = 'Stop'
$RepoUrl = 'https://github.com/1ouxilisi/ai-security-eval.git'
$Branch = 'main'

function Assert-Git {
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
        throw 'Git was not found in PATH. Install Git for Windows and reopen the terminal.'
    }
}

Assert-Git

if (-not (Test-Path -LiteralPath '.git')) {
    throw 'This script must be run from the repository root containing .git.'
}

Write-Host '[1/7] Checking working tree...'
$status = git status --porcelain
if ($status) {
    Write-Host 'Uncommitted changes found:'
    $status | ForEach-Object { Write-Host "  $_" }
    $answer = Read-Host 'Commit all changes before sync? Type YES to continue'
    if ($answer -ne 'YES') {
        throw 'Stopped because the working tree is not clean.'
    }
    git add -A
    git commit -m 'chore: sync local changes'
}

Write-Host '[2/7] Configuring remote...'
$existing = git remote get-url origin 2>$null
if ($LASTEXITCODE -eq 0 -and $existing) {
    if ($existing -ne $RepoUrl) {
        git remote set-url origin $RepoUrl
    }
} else {
    git remote add origin $RepoUrl
}

Write-Host '[3/7] Fetching remote skeleton...'
git fetch origin

Write-Host '[4/7] Preparing local branch...'
$currentBranch = (git branch --show-current).Trim()
if ($currentBranch -ne $Branch) {
    git branch -M $Branch
}

Write-Host '[5/7] Rebasing onto remote main...'
# The remote skeleton files may conflict with local versions. Resolve conflicts,
# then run: git rebase --continue
$rebaseExit = 0
git rebase origin/$Branch
$rebaseExit = $LASTEXITCODE
if ($rebaseExit -ne 0) {
    Write-Warning 'Rebase conflicts or another rebase issue occurred.'
    Write-Host 'Resolve conflicts, then run: git rebase --continue'
    Write-Host 'To abort: git rebase --abort'
    exit $rebaseExit
}

Write-Host '[6/7] Pushing main...'
git push -u origin $Branch
if ($LASTEXITCODE -ne 0) {
    throw 'Push to main failed. Do not force-push until the error is reviewed.'
}

Write-Host '[7/7] Pushing tags...'
git push origin --tags
if ($LASTEXITCODE -ne 0) {
    Write-Warning 'Tag push failed; main was already pushed.'
    exit $LASTEXITCODE
}

Write-Host 'Sync completed.'
