#requires -Version 5.1
<#
.SYNOPSIS
    End-to-end health check for the FaceTrust Auditor repository.

.DESCRIPTION
    Verifies the repository/branch state and the runnable parts of the project:

      * git branch, upstream, ahead/behind, working tree, branches, worktrees, stashes
      * Python / Node / npm toolchain and required local files
      * backend import, full pytest suite, optional evaluation evidence suite
      * frontend lint and production build
      * live backend and frontend HTTP health (if the services are running)

    Exit code is 0 when every executed check passes and 1 otherwise. Warnings
    (for example a dirty working tree or a service that is not running) do not
    fail the run.

.PARAMETER SkipTests
    Skip the full backend pytest suite (it takes several minutes).

.PARAMETER SkipFrontend
    Skip frontend lint and build.

.PARAMETER IncludeEvaluation
    Also run scripts/run_evaluation_suite.py. This rewrites files under
    docs/evidence, so it is opt-in.

.PARAMETER BackendUrl
    Base URL of a running backend. Default: http://127.0.0.1:8000

.PARAMETER FrontendUrl
    Base URL of a running frontend. Default: http://127.0.0.1:5173

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\check_project.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\check_project.ps1 -SkipTests -SkipFrontend
#>
[CmdletBinding()]
param(
    [switch]$SkipTests,
    [switch]$SkipFrontend,
    [switch]$IncludeEvaluation,
    [string]$BackendUrl = "http://127.0.0.1:8000",
    [string]$FrontendUrl = "http://127.0.0.1:5173"
)

$ErrorActionPreference = "Continue"
$script:Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$script:Results = New-Object System.Collections.Generic.List[object]
$script:Git = $null
$script:Python = $null
$script:Npm = $null
$script:Started = Get-Date

function Write-Section {
    param([string]$Title)
    Write-Host ""
    Write-Host ("=" * 72) -ForegroundColor Cyan
    Write-Host $Title -ForegroundColor Cyan
    Write-Host ("=" * 72) -ForegroundColor Cyan
}

function Add-Result {
    param(
        [string]$Area,
        [string]$Name,
        [ValidateSet("PASS", "FAIL", "WARN", "SKIP")]
        [string]$Status,
        [string]$Detail = ""
    )
    $script:Results.Add([pscustomobject]@{
        Area   = $Area
        Name   = $Name
        Status = $Status
        Detail = $Detail
    })
    $color = switch ($Status) {
        "PASS" { "Green" }
        "FAIL" { "Red" }
        "WARN" { "Yellow" }
        "SKIP" { "DarkGray" }
        default { "Gray" }
    }
    $suffix = if ($Detail) { " - $Detail" } else { "" }
    Write-Host ("  [{0,-4}] {1,-9} {2}{3}" -f $Status, $Area, $Name, $suffix) -ForegroundColor $color
}

function Resolve-Git {
    # C:\Windows\System32\git can be a zero-byte file that shadows the real
    # executable on some machines, so prefer known Git install paths and verify
    # that the candidate actually runs.
    $candidates = New-Object System.Collections.Generic.List[string]
    if ($env:ProgramFiles) {
        $candidates.Add((Join-Path $env:ProgramFiles "Git\cmd\git.exe"))
        $candidates.Add((Join-Path $env:ProgramFiles "Git\bin\git.exe"))
    }
    if (${env:ProgramFiles(x86)}) {
        $candidates.Add((Join-Path ${env:ProgramFiles(x86)} "Git\cmd\git.exe"))
    }
    if ($env:LOCALAPPDATA) {
        $candidates.Add((Join-Path $env:LOCALAPPDATA "Programs\Git\cmd\git.exe"))
    }
    foreach ($name in @("git.exe", "git")) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd -and $cmd.Source) { $candidates.Add($cmd.Source) }
    }
    foreach ($candidate in $candidates) {
        if (-not (Test-Path $candidate)) { continue }
        try {
            $version = & $candidate --version 2>$null
            if ($LASTEXITCODE -eq 0 -and $version -match "^git version") {
                return $candidate
            }
        } catch {
            # try the next candidate
        }
    }
    return $null
}

function Resolve-Python {
    $venv = Join-Path $script:Root ".venv\Scripts\python.exe"
    if (Test-Path $venv) { return $venv }
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) { return $cmd.Source }
    return $null
}

function Resolve-Npm {
    foreach ($name in @("npm.cmd", "npm")) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd -and $cmd.Source) { return $cmd.Source }
    }
    return $null
}

function Invoke-Native {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$Arguments = @()
    )
    & $FilePath @Arguments
    return $LASTEXITCODE
}

function Test-Http {
    param([string]$Url)
    try {
        $response = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 5 -ErrorAction Stop
        return [pscustomobject]@{
            Ok     = $true
            Status = [int]$response.StatusCode
            Body   = $response.Content
            Error  = $null
        }
    } catch {
        return [pscustomobject]@{
            Ok     = $false
            Status = $null
            Body   = $null
            Error  = $_.Exception.Message
        }
    }
}

Write-Host ""
Write-Host "FaceTrust Auditor - project health check" -ForegroundColor White
Write-Host ("Root: {0}" -f $script:Root) -ForegroundColor Gray
Write-Host ("Time: {0:yyyy-MM-dd HH:mm:ss}" -f $script:Started) -ForegroundColor Gray

$script:Git = Resolve-Git
$script:Python = Resolve-Python
$script:Npm = Resolve-Npm

Push-Location $script:Root
try {

    # ------------------------------------------------------------------ git
    Write-Section "Repository state"
    if (-not $script:Git) {
        Add-Result "git" "git executable" "FAIL" "no working git.exe found (PATH may be shadowed by C:\Windows\System32\git)"
    } else {
        Add-Result "git" "git executable" "PASS" $script:Git

        $branch = (& $script:Git rev-parse --abbrev-ref HEAD 2>$null)
        if ($LASTEXITCODE -eq 0 -and $branch) {
            Write-Host ("  Branch      : {0}" -f $branch)
        } else {
            Add-Result "git" "current branch" "FAIL" "not a git repository or detached HEAD"
        }

        $upstream = (& $script:Git rev-parse --abbrev-ref --symbolic-full-name "@{u}" 2>$null)
        if ($LASTEXITCODE -eq 0 -and $upstream) {
            Write-Host ("  Upstream    : {0}" -f $upstream)
            $counts = (& $script:Git rev-list --left-right --count "$upstream...HEAD" 2>$null)
            if ($LASTEXITCODE -eq 0 -and $counts) {
                $parts = $counts -split "\s+"
                $behind = $parts[0]
                $ahead = $parts[1]
                Write-Host ("  Ahead/Behind: {0} ahead, {1} behind {2}" -f $ahead, $behind, $upstream)
                if ([int]$ahead -gt 0) {
                    Add-Result "git" "sync with upstream" "WARN" "$ahead local commit(s) not pushed"
                } else {
                    Add-Result "git" "sync with upstream" "PASS" "not ahead"
                }
            }
        } else {
            Add-Result "git" "upstream" "WARN" "current branch has no upstream"
        }

        Write-Host "  Recent commits:"
        & $script:Git log --oneline --decorate -5 2>&1 | ForEach-Object { Write-Host ("    {0}" -f $_) }

        $porcelain = @(& $script:Git status --porcelain 2>$null)
        if ($LASTEXITCODE -ne 0) {
            Add-Result "git" "working tree" "FAIL" "git status failed"
        } elseif ($porcelain.Count -eq 0) {
            Add-Result "git" "working tree" "PASS" "clean"
        } else {
            Add-Result "git" "working tree" "WARN" ("{0} changed/untracked path(s)" -f $porcelain.Count)
            $porcelain | ForEach-Object { Write-Host ("    {0}" -f $_) }
        }

        Write-Host ""
        Write-Host "  Local branches:" -ForegroundColor Gray
        & $script:Git branch -vv 2>&1 | ForEach-Object { Write-Host ("    {0}" -f $_) }

        Write-Host ""
        Write-Host "  Remote branches:" -ForegroundColor Gray
        & $script:Git branch -r 2>&1 | ForEach-Object { Write-Host ("    {0}" -f $_) }

        Write-Host ""
        Write-Host "  Remotes:" -ForegroundColor Gray
        & $script:Git remote -v 2>&1 | ForEach-Object { Write-Host ("    {0}" -f $_) }

        Write-Host ""
        Write-Host "  Worktrees:" -ForegroundColor Gray
        & $script:Git worktree list 2>&1 | ForEach-Object { Write-Host ("    {0}" -f $_) }

        $stashes = @(& $script:Git stash list 2>$null)
        Write-Host ""
        if ($stashes.Count -eq 0) {
            Write-Host "  Stashes     : none" -ForegroundColor Gray
        } else {
            Write-Host "  Stashes     :" -ForegroundColor Gray
            $stashes | ForEach-Object { Write-Host ("    {0}" -f $_) }
        }
    }

    # ------------------------------------------------------------- toolchain
    Write-Section "Toolchain and local files"

    if ($script:Python) {
        $pyVersion = (& $script:Python --version 2>&1 | Out-String).Trim()
        Add-Result "env" "Python" "PASS" "$pyVersion ($script:Python)"
    } else {
        Add-Result "env" "Python" "FAIL" "python not found; install dependencies in .venv"
    }

    if (Test-Path (Join-Path $script:Root ".venv\Scripts\python.exe")) {
        Add-Result "env" "virtualenv" "PASS" ".venv present"
    } else {
        Add-Result "env" "virtualenv" "WARN" ".venv missing; falling back to system Python"
    }

    if (Test-Path (Join-Path $script:Root ".env")) {
        Add-Result "env" ".env" "PASS" "present"
    } else {
        Add-Result "env" ".env" "WARN" "missing; copy .env.example to .env"
    }

    $node = Get-Command node -ErrorAction SilentlyContinue
    if ($node) {
        $nodeVersion = (& $node.Source --version 2>&1 | Out-String).Trim()
        Add-Result "env" "Node.js" "PASS" "$nodeVersion"
    } else {
        Add-Result "env" "Node.js" "WARN" "node not found; frontend checks will be skipped"
    }

    if ($script:Npm) {
        $npmVersion = (& $script:Npm --version 2>&1 | Out-String).Trim()
        Add-Result "env" "npm" "PASS" "$npmVersion"
    } else {
        Add-Result "env" "npm" "WARN" "npm not found; frontend checks will be skipped"
    }

    if (Test-Path (Join-Path $script:Root "frontend\node_modules")) {
        Add-Result "env" "frontend dependencies" "PASS" "node_modules present"
    } else {
        Add-Result "env" "frontend dependencies" "WARN" "node_modules missing; run npm install in frontend"
    }

    # --------------------------------------------------------------- backend
    Write-Section "Backend"

    if ($script:Python) {
        & $script:Python -c "import app.main" 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Add-Result "backend" "import app.main" "PASS" "application imports"
        } else {
            Add-Result "backend" "import app.main" "FAIL" "import failed; see errors above"
        }
    } else {
        Add-Result "backend" "import app.main" "SKIP" "Python not available"
    }

    if (-not $SkipTests) {
        if ($script:Python) {
            Write-Host ""
            Write-Host "  Running full pytest suite (several minutes)..." -ForegroundColor Gray
            & $script:Python -m pytest -q
            if ($LASTEXITCODE -eq 0) {
                Add-Result "backend" "pytest" "PASS" "suite passed"
            } else {
                Add-Result "backend" "pytest" "FAIL" "suite failed (exit $LASTEXITCODE)"
            }
        } else {
            Add-Result "backend" "pytest" "SKIP" "Python not available"
        }
    } else {
        Add-Result "backend" "pytest" "SKIP" "disabled by -SkipTests"
    }

    if ($IncludeEvaluation) {
        if ($script:Python) {
            Write-Host ""
            Write-Host "  Running evaluation evidence suite..." -ForegroundColor Gray
            & $script:Python (Join-Path $script:Root "scripts\run_evaluation_suite.py")
            if ($LASTEXITCODE -eq 0) {
                Add-Result "backend" "evaluation suite" "PASS" "evidence generated under docs/evidence"
            } else {
                Add-Result "backend" "evaluation suite" "FAIL" "suite failed (exit $LASTEXITCODE)"
            }
        } else {
            Add-Result "backend" "evaluation suite" "SKIP" "Python not available"
        }
    } else {
        Add-Result "backend" "evaluation suite" "SKIP" "pass -IncludeEvaluation to run"
    }

    # -------------------------------------------------------------- frontend
    Write-Section "Frontend"

    if ($SkipFrontend) {
        Add-Result "frontend" "lint/build" "SKIP" "disabled by -SkipFrontend"
    } elseif (-not $script:Npm) {
        Add-Result "frontend" "lint/build" "SKIP" "npm not available"
    } else {
        Push-Location (Join-Path $script:Root "frontend")
        try {
            Write-Host ""
            Write-Host "  Running npm run lint..." -ForegroundColor Gray
            & $script:Npm run lint
            if ($LASTEXITCODE -eq 0) {
                Add-Result "frontend" "lint" "PASS" "oxlint clean"
            } else {
                Add-Result "frontend" "lint" "FAIL" "lint errors (exit $LASTEXITCODE)"
            }

            Write-Host ""
            Write-Host "  Running npm run build..." -ForegroundColor Gray
            & $script:Npm run build
            if ($LASTEXITCODE -eq 0) {
                Add-Result "frontend" "build" "PASS" "vite build succeeded"
            } else {
                Add-Result "frontend" "build" "FAIL" "build failed (exit $LASTEXITCODE)"
            }
        } finally {
            Pop-Location
        }
    }

    # -------------------------------------------------------------- services
    Write-Section "Running services (optional)"

    $health = Test-Http -Url "$BackendUrl/api/v1/health"
    if ($health.Ok) {
        $summary = $health.Body
        try {
            $json = $health.Body | ConvertFrom-Json
            $summary = "status=$($json.status), service=$($json.service), version=$($json.version)"
        } catch {
            # keep the raw body
        }
        Add-Result "services" "backend" "PASS" $summary
    } else {
        Add-Result "services" "backend" "WARN" "not reachable at $BackendUrl ($($health.Error))"
    }

    $front = Test-Http -Url $FrontendUrl
    if ($front.Ok) {
        Add-Result "services" "frontend" "PASS" "HTTP $($front.Status) at $FrontendUrl"
    } else {
        Add-Result "services" "frontend" "WARN" "not reachable at $FrontendUrl ($($front.Error))"
    }

} finally {
    Pop-Location
}

# ---------------------------------------------------------------- summary
Write-Section "Summary"

$passed = @($script:Results | Where-Object { $_.Status -eq "PASS" }).Count
$failed = @($script:Results | Where-Object { $_.Status -eq "FAIL" }).Count
$warned = @($script:Results | Where-Object { $_.Status -eq "WARN" }).Count
$skipped = @($script:Results | Where-Object { $_.Status -eq "SKIP" }).Count
$elapsed = (Get-Date) - $script:Started

if ($failed -gt 0) {
    Write-Host "  Failed checks:" -ForegroundColor Red
    $script:Results | Where-Object { $_.Status -eq "FAIL" } | ForEach-Object {
        Write-Host ("    - {0}: {1} ({2})" -f $_.Area, $_.Name, $_.Detail) -ForegroundColor Red
    }
}

Write-Host ""
Write-Host ("  PASS {0}   FAIL {1}   WARN {2}   SKIP {3}   ({4:mm\:ss})" -f `
    $passed, $failed, $warned, $skipped, $elapsed) -ForegroundColor $(if ($failed -gt 0) { "Red" } else { "Green" })

if ($failed -gt 0) {
    Write-Host "  RESULT: project has failing checks." -ForegroundColor Red
    exit 1
}

Write-Host "  RESULT: project checks passed." -ForegroundColor Green
exit 0
