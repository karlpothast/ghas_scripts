#Requires -Version 7.0
<#+.SYNOPSIS
Print a Dependabot terminal grid for high and critical severity alerts.
.DESCRIPTION
Uses gh to read existing GitHub alerts, with all pages included. Defaults to
open alerts, sorted by severity and then newest first. Requires authenticated
gh access with permission to read Dependabot alerts; jq is not required.

App comes from apps/APP or packages/APP in the manifest path. Root manifests
use '*'. Version is the dependency requirement, falling back to the advisory
vulnerable range; the API does not provide installed versions. Fix version is
the first patched version for this alert, not necessarily the latest release
or a fix for all advisories. Missing patch versions and CVEs display as N/A.
.PARAMETER Repo
OWNER/REPO. If omitted, detect the repository from the current directory.
.PARAMETER State
open (default), closed, fixed, dismissed, auto_dismissed, or all.
.PARAMETER Json
Output the selected original alerts as a JSON array instead of a terminal grid.
.EXAMPLE
./get_dependabot_rpt.ps1 karlpothast/ghas-npm-lab
.EXAMPLE
./get_dependabot_rpt.ps1 -State closed
.EXAMPLE
./get_dependabot_rpt.ps1 karlpothast/ghas-npm-lab -Json > alerts.json
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidatePattern('^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$')]
    [string] $Repo,

    [ValidateSet('open', 'closed', 'fixed', 'dismissed', 'auto_dismissed', 'all')]
    [string] $State = 'open',

    [switch] $Json
)

$ErrorActionPreference = 'Stop'

function Get-AlertSeverity($Alert) {
    $Alert.security_vulnerability.severity ?? $Alert.security_advisory.severity ?? 'unknown'
}

function Get-AppName($Alert) {
    $parts = ($Alert.dependency.manifest_path ?? '') -split '/'
    if ($parts.Count -eq 1) { return '*' }
    if ($parts.Count -gt 2 -and $parts[0] -in @('apps', 'packages')) {
        return $parts[1]
    }
    return $parts[0..($parts.Count - 2)] -join '/'
}

function Get-CleanCell($Value) {
    return ([string] $Value) -replace '[\x00-\x1f\x7f-\x9f]', ' '
}

try {
    if (-not (Get-Command gh -CommandType Application -ErrorAction SilentlyContinue)) {
        throw 'Required command not found: gh. Authenticate with gh auth login or set GH_TOKEN.'
    }

    if (-not $Repo) {
        $repoOutput = & gh repo view --json nameWithOwner --jq .nameWithOwner
        if ($LASTEXITCODE -ne 0) {
            throw 'Cannot determine repository. Pass OWNER/REPO explicitly.'
        }
        $Repo = ($repoOutput -join "`n").Trim()
        if ($Repo -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') {
            throw 'Repository must be OWNER/REPO.'
        }
    }

    # --slurp wraps the page arrays in a single JSON document for PowerShell.
    $pageOutput = & gh api --method GET --paginate --slurp `
        -H 'Accept: application/vnd.github+json' `
        "repos/$Repo/dependabot/alerts?per_page=100"
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not read Dependabot alerts. Check authentication, repository access, and whether Dependabot alerts are enabled.'
    }
    $pages = ConvertFrom-Json -InputObject ($pageOutput -join "`n") -AsHashtable -NoEnumerate
    $alerts = @(foreach ($page in $pages) { foreach ($alert in $page) { $alert } })
    $selected = @($alerts | Where-Object {
        $matchesState = $State -eq 'all' -or $_.state -eq $State -or (
            $State -eq 'closed' -and $_.state -in @('fixed', 'dismissed', 'auto_dismissed')
        )
        $matchesState -and (Get-AlertSeverity $_) -in @('critical', 'high')
    } | Sort-Object -Property @(
        @{ Expression = { if ((Get-AlertSeverity $_) -eq 'critical') { 0 } else { 1 } } }
        @{ Expression = { $_.created_at }; Descending = $true }
        @{ Expression = { $_.number }; Descending = $true }
    ))

    if ($Json) {
        ConvertTo-Json -InputObject $selected -Depth 100
        return
    }

    $rows = [System.Collections.Generic.List[object]]::new()
    $rows.Add(@('app', 'severity', 'package', 'version', 'fix version', 'cve-id'))
    foreach ($alert in $selected) {
        $severity = Get-AlertSeverity $alert
        $cells = @(
            (Get-AppName $alert)
            ($severity.Substring(0, 1).ToUpperInvariant() + $severity.Substring(1))
            ($alert.dependency.package.name ?? 'unknown')
            ($alert.dependency.version_requirement ?? $alert.security_vulnerability.vulnerable_version_range ?? 'unknown')
            ($alert.security_vulnerability.first_patched_version.identifier ?? 'N/A')
            ($alert.security_advisory.cve_id ?? 'N/A')
        )
        $rows.Add(@($cells | ForEach-Object { Get-CleanCell $_ }))
    }

    $widths = @(for ($i = 0; $i -lt 6; $i++) {
        ($rows | ForEach-Object { $_[$i].Length } | Measure-Object -Maximum).Maximum
    })
    $border = '+' + (($widths | ForEach-Object { '-' * ($_ + 2) }) -join '+') + '+'
    $border
    for ($r = 0; $r -lt $rows.Count; $r++) {
        $padded = for ($i = 0; $i -lt 6; $i++) {
            $rows[$r][$i].PadRight([int] $widths[$i])
        }
        '| ' + ($padded -join ' | ') + ' |'
        if ($r -eq 0) { $border }
    }
    $border
}
catch {
    Write-Error -Message $_.Exception.Message -ErrorAction Continue
    exit 1
}
