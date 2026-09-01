# SARIF corpus pipeline entrypoint (Windows host).
param(
    [string]$Csv = "G:\GitHub\structural-hashing\research\repo_survey\repos\all_repos.csv",
    [string]$Output = "",
    [string]$Work = "",
    [int]$RepoWorkers = 1,
    [int]$ExtractWorkers = 4,
    [switch]$UseDocker,
    [switch]$Force,
    [int]$Limit = 0,
    [int]$Offset = 0,
    [switch]$InContainer
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)

if (-not $Output) { $Output = Join-Path $Root "outputs\corpus" }
if (-not $Work) { $Work = Join-Path $Root "work\corpus-repos" }

New-Item -ItemType Directory -Force -Path $Output, $Work | Out-Null

if (-not $env:SNYK_TOKEN) {
    Write-Error "SNYK_TOKEN is required"
}

if ($InContainer) {
    $composeFile = Join-Path $Root "docker\docker-compose.corpus.yml"
    $env:CORPUS_CSV = $Csv
    if (-not $env:SNYK_TOKEN) {
        Write-Error "SNYK_TOKEN is required for container runs. Run 'snyk auth' locally or export SNYK_TOKEN."
    }
    $env:CORPUS_MEM_LIMIT = if ($env:CORPUS_MEM_LIMIT) { $env:CORPUS_MEM_LIMIT } else { "8g" }
    $env:CORPUS_CPUS = if ($env:CORPUS_CPUS) { $env:CORPUS_CPUS } else { "4" }
    $env:REPO_WORKERS = "$RepoWorkers"
    $env:EXTRACT_WORKERS = "$ExtractWorkers"
    $env:CORPUS_LIMIT = "$Limit"
    $env:CORPUS_OFFSET = "$Offset"
    $env:CORPUS_FORCE = if ($Force) { "1" } else { "0" }
    Push-Location (Join-Path $Root "docker")
    try {
        docker compose -f docker-compose.corpus.yml build corpus-pipeline
        if ($Limit -gt 0 -or $Offset -gt 0) {
            docker compose -f docker-compose.corpus.yml run --rm corpus-pipeline
        } else {
            docker compose -f docker-compose.corpus.yml up --abort-on-container-exit corpus-pipeline
        }
    } finally {
        Pop-Location
    }
    exit $LASTEXITCODE
}

$argsList = @(
    (Join-Path $Root "scripts\orchestrator.py"),
    "--csv", $Csv,
    "--output", $Output,
    "--work-dir", $Work,
    "--tools", "snyk",
    "--repo-workers", "$RepoWorkers",
    "--extract-workers", "$ExtractWorkers",
    "--progress-file", (Join-Path $Output "progress.jsonl")
)

if ($Limit -gt 0) { $argsList += @("--limit", "$Limit") }
if ($Offset -gt 0) { $argsList += @("--offset", "$Offset") }
if ($UseDocker) { $argsList += "--docker" }
if ($Force) { $argsList += "--force" }

Write-Host "Starting corpus pipeline (output=$Output)"
Write-Host "Progress: $(Join-Path $Output 'progress.jsonl')"
Write-Host "Summary:  $(Join-Path $Output 'progress.summary.json')"

python @argsList
