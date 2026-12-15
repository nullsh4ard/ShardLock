$ErrorActionPreference = "Stop"

Write-Host "=== 1. Generating native ShardLock icons ===" -ForegroundColor Cyan
node scripts/generate-icons.mjs

Write-Host "`n=== 2. Running workspace checks and unit tests ===" -ForegroundColor Cyan
cargo check --workspace
if ($LASTEXITCODE -ne 0) { throw "cargo check failed" }

cargo test --workspace
if ($LASTEXITCODE -ne 0) { throw "cargo test failed" }

Write-Host "`n=== 3. Building desktop frontend (apps/desktop) ===" -ForegroundColor Cyan
Push-Location apps/desktop
try {
    npm.cmd install
    if ($LASTEXITCODE -ne 0) { throw "npm.cmd install failed" }

    npm.cmd run build
    if ($LASTEXITCODE -ne 0) { throw "npm.cmd run build failed" }
}
finally {
    Pop-Location
}

Write-Host "`n=== 4. Verifying .gitignore protection ===" -ForegroundColor Cyan
$ignored = git check-ignore PROJECT_STATE.md AI_CHANGELOG.md GEMINI.md .antigravity/ dist-release/
if (-not ($ignored -match "PROJECT_STATE\.md") -or -not ($ignored -match "AI_CHANGELOG\.md") -or -not ($ignored -match "GEMINI\.md")) {
    throw "ERROR: PROJECT_STATE.md, AI_CHANGELOG.md, or GEMINI.md is not ignored in .gitignore!"
}
Write-Host "Verified: local memory and GEMINI.md are protected by .gitignore." -ForegroundColor Green

Write-Host "`n=== 5. Staging and checking diff ===" -ForegroundColor Cyan
git status -s
git add .

$staged = git diff --cached --name-only
if ($staged -match "PROJECT_STATE\.md" -or $staged -match "AI_CHANGELOG\.md" -or $staged -match "GEMINI\.md") {
    git reset HEAD PROJECT_STATE.md AI_CHANGELOG.md GEMINI.md
    throw "ABORTED: Protected local files must never be committed!"
}

Write-Host "`nReady to commit and push cleanly to origin/main." -ForegroundColor Green
