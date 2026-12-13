#Requires -Version 7.0

<#
.SYNOPSIS
Audit and remediate npm ecosystem Dependabot vulnerabilities across repositories.
.DESCRIPTION
Standalone PowerShell entry point for the same remediation engine used by
scripts/ghas/bash/fix_dependabot_issues.sh. No Bash, jq, Python, Nx CLI, or repository
helper installation is required. Supports npm, pnpm, Yarn Classic, and Yarn >=2.4.
Discovers workspaces and independent nested projects. The default is a dry run.

Requires Node.js >=18 and a standard npm >=8.3 installation with its bundled
semver, package-spec, and workspace libraries. Windows additionally uses npm's
bundled cross-spawn library to handle .cmd shims safely. Activate the repository's
pinned package-manager version before running. Live GitHub reads require gh with
Dependabot alerts:read permission, or security_events for classic tokens.

Apply runs back up dependency files and restore a project's files if remediation
fails. Previously completed projects retain their fixes. Major upgrades and new
overrides are opt-in. Lifecycle/build scripts are disabled during remediation.
Verification commands run as explicit PowerShell commands after remediation.
No commit, push, pull request, or alert dismissal is performed.

Exit codes: 0 = selected local findings verified clean, 1 = findings remain or
fixes planned, 2 = error/incomplete verification, 130/143 = engine interrupted.
PowerShell parameter binding errors follow the host's exit-code behavior.
OS crashes and forced process termination cannot guarantee rollback.
.PARAMETER Repo
GitHub OWNER/REPO; may also be the first positional argument. Otherwise infer it
from the checkout using gh. Omit when using AuditOnly.
.PARAMETER Root
Directory to scan. Defaults to the Git top level, otherwise the current directory.
.PARAMETER GitHubHost
GitHub Enterprise hostname, without a URL scheme. Alias: Hostname. Uses GH_HOST
when omitted. This parameter does not replace the automatic PowerShell Host variable.
.PARAMETER AlertsFile
Saved Dependabot JSON instead of live GitHub access. Accepts flat arrays,
concatenated page arrays, and gh api --paginate --slurp arrays.
.PARAMETER AuditOnly
Use native local audits without reading GitHub alerts. Registry access is needed.
.PARAMETER Apply
Update manifests and native lockfiles. By default, only inspect and plan.
.PARAMETER DryRun
Explicitly inspect and plan. Alias: WhatIf. Mutually exclusive with Apply.
.PARAMETER AllowMajor
Permit targeted upgrades outside the current compatible release line, including
potentially breaking pre-1.0 changes.
.PARAMETER AllowOverrides
Permit new root npm overrides or Yarn resolutions. pnpm's native audit --fix
requires both AllowOverrides and AllowMajor. Existing custom rules are retained.
.PARAMETER AllowDirty
Allow existing Git changes; back up the starting dependency files before fixing.
.PARAMETER Install
Also synchronize installed dependencies. Yarn 1/2 always perform an installation
when fixing. Lifecycle/build scripts stay disabled.
.PARAMETER Severity
Minimum reported severity: low (default), moderate, medium, high, or critical.
Native fixes may also remediate lower severities. Medium is an alias for moderate.
.PARAMETER Exclude
Array of root-relative exclusion globs. Exclude an entire install root to omit
a workspace; excluding only some actual members is rejected.
.PARAMETER IncludeGenerated
Also scan build, dist, coverage, out, .next, .nuxt, .output, and target directories.
.PARAMETER ListProjects
Discover install roots and workspace members, then exit without audits/GitHub.
.PARAMETER ReportDirectory
New/empty directory for report.json, command logs, and original backups.
Defaults to a private temporary directory. Alias: ReportDir.
.PARAMETER TimeoutSeconds
Timeout for each external command, in seconds; default 300. Alias: Timeout.
.PARAMETER VerifyCommand
Array of PowerShell command strings to run at Root after applying fixes. Runs
with the current PowerShell executable, without profiles. Failures return 2 and
leave completed dependency changes available for review. Use Install when checks
need the updated installed dependency tree.
.PARAMETER Help
Show detailed PowerShell help without requiring Node or other tools. Alias: h.
.EXAMPLE
./fix_dependabot_issues.ps1 -Root C:\work\repo
.EXAMPLE
./fix_dependabot_issues.ps1 acme/repo -Root C:\work\repo -Apply
.EXAMPLE
./fix_dependabot_issues.ps1 -Root C:\work\repo -AuditOnly -Apply
.EXAMPLE
./fix_dependabot_issues.ps1 -Root C:\work\repo -Apply -AllowMajor -AllowOverrides
.EXAMPLE
./fix_dependabot_issues.ps1 -Root C:\work\repo -Apply -Install -VerifyCommand 'npm test', 'npm run build'
.EXAMPLE
./fix_dependabot_issues.ps1 -Root /work/repo -Exclude 'examples/**', 'fixtures/**' -ListProjects
.LINK
../README.md
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Position = 0)] [string] $Repo,
    [string] $Root,
    [Alias('Hostname')] [string] $GitHubHost,
    [string] $AlertsFile,
    [switch] $AuditOnly,
    [switch] $Apply,
    [Alias('WhatIf')] [switch] $DryRun,
    [switch] $AllowMajor,
    [switch] $AllowOverrides,
    [switch] $AllowDirty,
    [switch] $Install,
    [string] $Severity = 'low',
    [string[]] $Exclude = @(),
    [switch] $IncludeGenerated,
    [switch] $ListProjects,
    [Alias('ReportDir')] [string] $ReportDirectory,
    [Alias('Timeout')] [int] $TimeoutSeconds = 300,
    [string[]] $VerifyCommand = @(),
    [Alias('h')] [switch] $Help
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($Help) {
    Get-Help -Name $PSCommandPath -Detailed
    exit 0
}

# Literal embedded source: JavaScript template strings and user inputs are never
# evaluated by PowerShell. This .ps1 remains usable when copied on its own.
$TaskEngineSource = @'
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const { createInterface } = require('node:readline');
const windows = process.platform === 'win32';
let platformSpawn = spawn;
let invocation;
let completing = false;

const HELP = `Usage: ./fix_dependabot_issues.ps1 [-Repo OWNER/REPO] [-Root DIR] [-Apply]
Run Get-Help ./fix_dependabot_issues.ps1 -Detailed for all PowerShell parameters.
The default is a dry run. See ../README.md for remediation policies.
`;

const opt = { root: null, repo: null, hostname: process.env.GH_HOST || null,
    alertsFile: null, auditOnly: false, apply: false, allowMajor: false,
    allowOverrides: false, allowDirty: false, install: false, list: false,
    generated: false, severity: 'low', excludes: [], verify: [], timeout: 300,
    reportDir: null };
let report = null;
let reportDir = null;
let root;
let gitRoot = null;
let activeChild = null;
let interrupted = 0;
let lockDir = null;
let sequence = 0;
let semver;
let npa;
let mapWorkspaces;
let match;
const levels = { info: 0, low: 1, moderate: 2, high: 3, critical: 4 };
const locks = ['npm-shrinkwrap.json', 'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb'];
const sections = ['dependencies', 'devDependencies', 'optionalDependencies'];
const hardExcluded = new Set(['.git', 'node_modules', '.yarn', '.pnpm-store', '.nx', '.turbo', '.cache', '.venv', 'venv']);
const generated = new Set(['build', 'dist', 'coverage', 'out', '.next', '.nuxt', '.output', 'target']);
const secrets = Object.entries(process.env)
    .filter(([key, value]) => /(?:token|password|secret|authorization)/i.test(key) && value && value.length >= 8)
    .map(([, value]) => value);

function clean(value) {
    let text = String(value).replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '')
        .replace(/[\x00-\x08\x0b-\x1f\x7f]/g, '')
        .replace(/(https?:\/\/)[^\s/@]+:[^\s/@]+@/g, '$1[REDACTED]@')
        .replace(/((?:_authToken|_password|authorization)\s*[=:]\s*)\S+/gi, '$1[REDACTED]');
    for (const secret of secrets) text = text.split(secret).join('[REDACTED]');
    return text;
}
function log(message) { process.stderr.write(`${clean(message)}\n`); }
function fail(message) { throw new Error(message); }
function exists(file) { return fs.existsSync(file); }
function inside(base, file) {
    const relative = path.relative(base, file);
    return relative === '' || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative));
}
function relative(file) { return path.relative(root, file).split(path.sep).join('/') || '.'; }
function regular(file) {
    if (!inside(root, file)) fail(`Dependency metadata is outside --root: ${file}`);
    let parent = path.dirname(file);
    while (!exists(parent)) parent = path.dirname(parent);
    if (!inside(root, fs.realpathSync(parent))) fail(`Dependency metadata has a parent outside --root: ${file}`);
    let stat;
    try { stat = fs.lstatSync(file); } catch (error) { if (error.code === 'ENOENT') return false; throw error; }
    if (stat.isSymbolicLink() || !inside(root, fs.realpathSync(file)))
        fail(`Refusing a symlink or a file outside --root: ${file}`);
    if (!fs.statSync(file).isFile()) fail(`Expected a regular file: ${file}`);
    return true;
}
function readJson(file) {
    regular(file);
    let data;
    try { data = JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '')); }
    catch (error) { fail(`Invalid JSON in ${relative(file)}: ${error.message}`); }
    if (!data || typeof data !== 'object' || Array.isArray(data)) fail(`Expected a JSON object in ${relative(file)}`);
    return data;
}
function severity(value) { return value === 'medium' ? 'moderate' : (value || 'unknown'); }
function selected(item) { return (levels[severity(item.severity)] ?? 5) >= levels[opt.severity]; }
function validateName(name) {
    if (typeof name !== 'string' || name.startsWith('-')) fail(`Unsafe dependency name: ${name}`);
    try { npa.resolve(name, '*', root); } catch { fail(`Invalid dependency name: ${name}`); }
}
function normalizedRange(value) {
    if (typeof value !== 'string' || !value.trim()) return null;
    const range = value.replace(/,\s*/g, ' ').trim();
    return semver.validRange(range) ? range : null;
}
function which(name) {
    const extensions = windows && !path.extname(name) ?
        (process.env.PATHEXT || '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean) : [''];
    for (const directory of (process.env.PATH || '').split(path.delimiter)) {
        for (const extension of extensions) {
            const file = path.resolve(directory.replace(/^"|"$/g, '') || '.', `${name}${extension}`);
            try {
                fs.accessSync(file, fs.constants.X_OK);
                if (fs.statSync(file).isFile()) return file;
            } catch { /* next PATH/PATHEXT entry */ }
        }
    }
    return null;
}
function argumentsFrom(argv) {
    let mode = null;
    const values = new Map([['--root', 'root'], ['--repo', 'repo'], ['--hostname', 'hostname'],
        ['--alerts-file', 'alertsFile'], ['--severity', 'severity'], ['--report-dir', 'reportDir'], ['--timeout', 'timeout']]);
    const flags = new Map([['--audit-only', 'auditOnly'], ['--allow-major', 'allowMajor'],
        ['--allow-overrides', 'allowOverrides'], ['--allow-dirty', 'allowDirty'],
        ['--install', 'install'], ['--list-projects', 'list'], ['--include-generated', 'generated']]);
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '--help' || arg === '-h') { process.stdout.write(HELP); return false; }
        if (arg === '--apply' || arg === '--dry-run') {
            if (mode && mode !== arg) fail('--apply and --dry-run are mutually exclusive');
            mode = arg; opt.apply = arg === '--apply';
        } else if (values.has(arg) || arg === '--exclude' || arg === '--verify-command') {
            const value = argv[++i];
            if (!value || value.startsWith('--')) fail(`${arg} requires a value`);
            if (arg === '--exclude') opt.excludes.push(value.replace(/^\.\//, '').replace(/\/$/, ''));
            else if (arg === '--verify-command') opt.verify.push(value);
            else opt[values.get(arg)] = value;
        } else if (flags.has(arg)) opt[flags.get(arg)] = true;
        else if (!arg.startsWith('-') && !opt.repo) opt.repo = arg;
        else fail(`Unknown argument: ${arg}; see --help`);
    }
    opt.severity = severity(opt.severity);
    if (!(opt.severity in levels) || opt.severity === 'info') fail('Invalid --severity; see --help');
    opt.timeout = Number(opt.timeout);
    if (!Number.isSafeInteger(opt.timeout) || opt.timeout < 1 || opt.timeout > 86400) fail('--timeout must be an integer from 1 to 86400');
    if (opt.repo && !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(opt.repo)) fail('--repo must be OWNER/REPO');
    if (opt.hostname && !/^[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]+)?$/.test(opt.hostname)) fail('--hostname must be a hostname, without a URL scheme');
    if (opt.auditOnly && (opt.alertsFile || opt.repo)) fail('--audit-only cannot be combined with --repo or --alerts-file');
    if (opt.alertsFile) opt.alertsFile = path.resolve(opt.alertsFile);
    return true;
}

function stopChild(signal = 'SIGTERM') {
    const child = activeChild;
    if (!child?.pid || child.exitCode !== null || child.signalCode !== null) return;
    if (windows) {
        // Kill the active package process tree, keeping this engine alive so its
        // catch/finally blocks can restore dependency files and write the report.
        const taskkill = path.join(process.env.SystemRoot || 'C:\Windows', 'System32', 'taskkill.exe');
        const killer = spawn(taskkill, ['/PID', String(child.pid), '/T', '/F'],
            { stdio: 'ignore', windowsHide: true });
        killer.on('error', () => { try { child.kill(); } catch { /* already stopped */ } });
        return;
    }
    try { process.kill(-child.pid, signal); }
    catch { try { child.kill(signal); } catch { /* already exited */ } }
}
function requestCancellation(code) {
    if (interrupted) return;
    interrupted = code; stopChild();
    const timer = setTimeout(() => stopChild('SIGKILL'), 2000);
    timer.unref();
}
for (const [signal, code] of [['SIGINT', 130], ['SIGTERM', 143]]) {
    process.on(signal, () => requestCancellation(code));
}

// The first line carries JSON, avoiding all platform shell quoting for user
// arguments. Keep the channel open for cancellation and parent-disconnect cleanup.
const control = createInterface({ input: process.stdin, crlfDelay: Infinity });
const launchReady = new Promise((resolve, reject) => {
    let initialized = false;
    control.on('line', line => {
        if (initialized) { if (line === 'cancel') requestCancellation(130); return; }
        initialized = true;
        try {
            const data = JSON.parse(line);
            if (!Array.isArray(data.args) || data.args.some(value => typeof value !== 'string') ||
                typeof data.verificationShell !== 'string' || !path.isAbsolute(data.verificationShell))
                throw new Error('Invalid PowerShell launcher invocation');
            invocation = data;
            resolve();
        } catch (error) { reject(error); }
    });
    control.on('close', () => {
        if (completing) return;
        if (!initialized) reject(new Error('PowerShell launcher closed before initialization'));
        else requestCancellation(143);
    });
});
for (const stream of [process.stdout, process.stderr]) {
    stream.on('error', error => {
        // A terminated parent may close its output pipes while rollback runs.
        if (error.code !== 'EPIPE') requestCancellation(143);
    });
}

async function run(command, args, cwd, label, extraEnv = {}) {
    if (interrupted) fail('Interrupted');
    const id = String(++sequence).padStart(4, '0');
    if (reportDir) log(`[${relative(cwd)}] ${label}`);
    const started = Date.now();
    const result = await new Promise(resolve => {
        let stdout = '', stderr = '', problem = null;
        let killTimer;
        const child = platformSpawn(command, args, { cwd, detached: !windows, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
            env: { ...process.env, NO_COLOR: '1', FORCE_COLOR: '0',
                COREPACK_ENABLE_AUTO_PIN: '0', COREPACK_ENABLE_DOWNLOAD_PROMPT: '0',
                npm_config_ignore_scripts: 'true', YARN_ENABLE_SCRIPTS: 'false', ...extraEnv } });
        activeChild = child;
        const terminate = message => {
            problem = message;
            stopChild();
            killTimer = setTimeout(() => stopChild('SIGKILL'), 2000);
        };
        for (const [stream, name] of [[child.stdout, 'stdout'], [child.stderr, 'stderr']]) {
            stream.setEncoding('utf8');
            stream.on('data', chunk => {
                if (name === 'stdout') stdout += chunk; else stderr += chunk;
                if (stdout.length + stderr.length > 64 * 1024 * 1024 && !problem) terminate('Command output exceeded 64 MiB');
            });
        }
        const timer = setTimeout(() => terminate(`Command timed out after ${opt.timeout}s`), opt.timeout * 1000);
        const heartbeat = setInterval(() => log(`[${relative(cwd)}] Still running: ${label}`), 30000);
        child.on('error', error => { problem = error.message; });
        child.on('close', (code, signal) => {
            clearTimeout(timer); clearTimeout(killTimer); clearInterval(heartbeat); activeChild = null;
            resolve({ code, signal, stdout, stderr, problem });
        });
    });
    if (reportDir) {
        const file = path.join(reportDir, 'logs', `${id}.log`);
        fs.writeFileSync(file, clean(`${JSON.stringify({ command, args, cwd, label, code: result.code,
            signal: result.signal, problem: result.problem, elapsedMs: Date.now() - started })}\n\nSTDOUT\n${result.stdout}\nSTDERR\n${result.stderr}`), { mode: 0o600 });
        report.commands.push({ label, directory: relative(cwd), log: path.relative(reportDir, file), code: result.code });
    }
    if (interrupted) fail('Interrupted');
    if (result.problem) fail(`${label}: ${result.problem}`);
    return result;
}
function checked(result, label) {
    if (result.code !== 0) fail(`${label} failed (exit ${result.code ?? result.signal}): ${clean(result.stderr || result.stdout).slice(-1800)}`);
    return result.stdout;
}
function jsonOutput(result, label) {
    const text = checked(result, label);
    try { return JSON.parse(text); } catch { fail(`${label} did not return valid JSON`); }
}
function jsonDocuments(text) {
    // Accept gh --paginate (concatenated documents), --slurp, or NDJSON.
    const documents = [];
    let start = -1, depth = 0, quoted = false, escaped = false;
    for (let i = 0; i < text.length; i++) {
        const char = text[i];
        if (start < 0) {
            if (/\s/.test(char)) continue;
            if (char !== '{' && char !== '[') fail('Expected JSON objects or arrays');
            start = i;
        }
        if (quoted) {
            if (escaped) escaped = false;
            else if (char === '\\') escaped = true;
            else if (char === '"') quoted = false;
        } else if (char === '"') quoted = true;
        else if (char === '{' || char === '[') depth++;
        else if (char === '}' || char === ']') {
            depth--;
            if (depth === 0) { documents.push(JSON.parse(text.slice(start, i + 1))); start = -1; }
        }
    }
    if (start >= 0 || quoted || depth !== 0) fail('Truncated JSON output');
    if (!documents.length) fail('Empty JSON output');
    return documents;
}
function tooling() {
    if (Number(process.versions.node.split('.')[0]) < 18) fail('Node.js 18 or newer is required');
    const npm = which('npm');
    if (!npm) fail('A standard npm >=8.3 installation is required, including for Yarn and pnpm repositories');
    const paths = [path.dirname(fs.realpathSync(npm)),
        path.join(path.dirname(fs.realpathSync(npm)), 'node_modules', 'npm'),
        path.join(path.dirname(process.execPath), 'node_modules', 'npm'),
        path.resolve(path.dirname(process.execPath), '../lib/node_modules/npm'), '/usr/share/nodejs/npm'];
    function bundled(name) {
        try { return require(require.resolve(name, { paths })); }
        catch { fail(`Cannot locate npm's bundled ${name} module. Use a standard Node/npm installation; no repository dependencies are installed by this script.`); }
    }
    semver = bundled('semver'); npa = bundled('npm-package-arg'); mapWorkspaces = bundled('@npmcli/map-workspaces');
    // Use npm's maintained Windows argument escaping and .cmd resolution.
    // Never use spawn({shell:true}) on interpolated package names or paths.
    if (windows) platformSpawn = bundled('cross-spawn');
    const minimatch = bundled('minimatch'); match = minimatch.minimatch || minimatch;
}
function excluded(file) {
    const rel = relative(file);
    return opt.excludes.some(pattern => match(rel, pattern, { dot: true }) || match(rel, `${pattern}/**`, { dot: true }));
}

function detectManager(directory, data) {
    const found = locks.filter(name => exists(path.join(directory, name)));
    for (const name of found) regular(path.join(directory, name));
    const managers = [...new Set(found.map(name => name.startsWith('pnpm-') ? 'pnpm' : name === 'yarn.lock' ? 'yarn' : name.startsWith('bun.') ? 'bun' : 'npm'))];
    const pin = data.packageManager || (data.devEngines?.packageManager?.name &&
        `${data.devEngines.packageManager.name}@${data.devEngines.packageManager.version || '*'}`);
    const pinned = typeof pin === 'string' ? pin.match(/^(npm|pnpm|yarn|bun)@(.+)$/) : null;
    if (pin && !pinned) fail(`Unsupported packageManager in ${relative(directory)}: ${pin}`);
    if (managers.length > 1) fail(`Conflicting lockfiles in ${relative(directory)}: ${found.join(', ')}. Select the authoritative package manager before applying fixes.`);
    const configured = exists(path.join(directory, 'pnpm-workspace.yaml')) ? 'pnpm' :
        ['.yarnrc.yml', '.yarnrc'].some(name => exists(path.join(directory, name))) ? 'yarn' : 'npm';
    const manager = managers[0] || pinned?.[1] || configured;
    if (pinned && pinned[1] !== manager) fail(`packageManager and lockfile disagree in ${relative(directory)}`);
    if (manager === 'bun') fail(`Bun lockfiles require manual remediation; this script will not convert ${relative(directory)} to npm`);
    return { manager, pin: pinned?.[2] || null, lock: found.find(name =>
        manager === 'npm' ? name.endsWith('.json') : manager === 'pnpm' ? name === 'pnpm-lock.yaml' : name === 'yarn.lock') ||
        (manager === 'npm' ? 'package-lock.json' : manager === 'pnpm' ? 'pnpm-lock.yaml' : 'yarn.lock') };
}
async function discover() {
    const manifests = new Map();
    const markers = new Set();
    function walk(directory) {
        if (directory !== root && exists(path.join(directory, '.git'))) {
            report.warnings.push(`Skipped nested Git repository: ${relative(directory)}. Run separately with --root.`); return;
        }
        const entries = fs.readdirSync(directory, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
        for (const entry of entries) {
            const file = path.join(directory, entry.name);
            if (excluded(file)) continue;
            if (entry.isSymbolicLink()) {
                if (entry.name === 'package.json' || locks.includes(entry.name) || entry.name === 'pnpm-workspace.yaml')
                    fail(`Dependency metadata must not be a symlink: ${relative(file)}`);
                continue;
            }
            if (entry.isDirectory()) {
                if (!hardExcluded.has(entry.name) && (opt.generated || !generated.has(entry.name)) &&
                    !(reportDir && inside(reportDir, file))) walk(file);
            } else if (entry.name === 'package.json') manifests.set(directory, { file, data: readJson(file) });
            else if (entry.name === 'pnpm-workspace.yaml') { regular(file); markers.add(directory); }
            else if (entry.name === 'package.yaml' || entry.name === 'package.json5')
                fail(`Unsupported manifest ${relative(file)}; convert it to package.json before automatic remediation`);
        }
    }
    walk(root);
    for (const directory of markers) if (!manifests.has(directory)) manifests.set(directory, { file: null, data: {} });
    const owners = new Map();
    const contexts = [];
    const directories = [...manifests.keys()].sort((a, b) => a.split(path.sep).length - b.split(path.sep).length || a.localeCompare(b));
    for (const directory of directories) {
        if (owners.has(directory)) continue;
        const manifest = manifests.get(directory);
        const workspace = Boolean(manifest.data.workspaces || markers.has(directory));
        if (!workspace && !locks.some(name => exists(path.join(directory, name))) &&
            !sections.some(section => Object.keys(manifest.data[section] || {}).length) &&
            !Object.keys(manifest.data.peerDependencies || {}).length) continue;
        const detected = detectManager(directory, manifest.data);
        if (!which(detected.manager)) fail(`Required package manager not found: ${detected.manager} (${relative(directory)}). Install the repository's pinned version.`);
        const context = { directory, name: relative(directory), ...detected, workspace,
            members: [manifest], notes: [], changes: [], changedFiles: [], errors: [], gh: [] };
        let memberPaths = [];
        if (markers.has(directory)) {
            if (detected.manager !== 'pnpm') fail(`pnpm-workspace.yaml conflicts with ${detected.manager} in ${context.name}`);
            const listing = jsonOutput(await run('pnpm', ['--recursive', 'list', '--depth', '-1', '--json'], directory,
                'Discover pnpm workspace members'), 'pnpm workspace discovery');
            if (!Array.isArray(listing)) fail('pnpm workspace discovery returned an unexpected schema');
            memberPaths = listing.map(item => item.path).filter(Boolean).map(file => path.resolve(file));
        } else if (manifest.data.workspaces) {
            const workspaces = await mapWorkspaces({ cwd: directory, pkg: manifest.data });
            memberPaths = [...workspaces.values()].map(file => path.resolve(file));
        }
        owners.set(directory, context);
        for (const member of memberPaths) {
            if (member === directory) continue;
            if (!inside(root, member) || fs.realpathSync(member) !== member) fail(`Workspace member escapes --root or uses a symlink: ${member}`);
            if (!manifests.has(member)) {
                // Excluding part of an actual workspace cannot isolate the native install.
                fail(`Workspace member ${relative(member)} was excluded or is in a nested Git repository. Scan the complete workspace, or exclude its install root.`);
            }
            if (owners.has(member)) fail(`Overlapping workspace roots at ${relative(member)}`);
            const child = manifests.get(member);
            const childPin = child.data.packageManager?.split('@')[0];
            if (childPin && childPin !== context.manager) fail(`Workspace member ${relative(member)} declares a different package manager`);
            if (locks.some(name => exists(path.join(member, name)))) context.notes.push(`Workspace member lockfile ignored by the root install: ${relative(member)}`);
            owners.set(member, context); context.members.push(child);
        }
        const versionResult = await run(context.manager, ['--version'], directory, `Check ${context.manager} version`);
        const version = checked(versionResult, `${context.manager} --version`).trim();
        if (!semver.valid(version)) fail(`Could not determine ${context.manager} version in ${context.name}: ${version}`);
        context.version = version;
        if (context.manager === 'npm' && semver.lt(version, '8.3.0')) fail('npm >=8.3 is required');
        if (context.manager === 'yarn' && semver.major(version) === 2 && semver.lt(version, '2.4.0'))
            fail('Yarn Classic or Yarn >=2.4 is required for native audit and build suppression support');
        if (context.pin) {
            const range = context.pin.split('+')[0];
            if (semver.validRange(range) && !semver.satisfies(version, range))
                fail(`${context.name} pins ${context.manager}@${range}, but ${version} is active. Activate the pinned version first.`);
        }
        const nodeEngine = manifest.data.engines?.node;
        if (nodeEngine && normalizedRange(nodeEngine) && !semver.satisfies(process.versions.node, nodeEngine))
            fail(`${context.name} requires Node ${nodeEngine}; active Node is ${process.versions.node}`);
        contexts.push(context);
    }
    if (!contexts.length) fail('No installable package.json files or pnpm workspaces found under --root');
    return { contexts, owners };
}

async function githubAlerts(owners) {
    if (opt.auditOnly) return;
    let documents;
    if (opt.alertsFile) documents = jsonDocuments(fs.readFileSync(opt.alertsFile, 'utf8').replace(/^\uFEFF/, ''));
    else {
        if (!which('gh')) fail('gh is required for GitHub alerts. Use --alerts-file or --audit-only to work without gh.');
        if (!opt.repo) {
            const data = jsonOutput(await run('gh', ['repo', 'view', '--json', 'nameWithOwner', '--jq', '.'], root,
                'Identify GitHub repository', opt.hostname ? { GH_HOST: opt.hostname } : {}), 'gh repo view');
            opt.repo = data.nameWithOwner;
            if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(opt.repo || '')) fail('Cannot infer OWNER/REPO; pass --repo explicitly');
        }
        const args = ['api', '--method', 'GET', '--paginate', '--slurp', '-H', 'Accept: application/vnd.github+json'];
        if (opt.hostname) args.push('--hostname', opt.hostname);
        args.push(`repos/${opt.repo}/dependabot/alerts?state=open&ecosystem=npm&per_page=100`);
        const result = await run('gh', args, root, 'Read all open npm Dependabot alerts');
        if (result.code !== 0) fail(`Cannot read Dependabot alerts. Check authentication, Dependabot alerts:read permission, and repository settings. ${clean(result.stderr).slice(-1000)}`);
        documents = jsonDocuments(result.stdout);
    }
    report.repository = opt.repo;
    const flattened = [];
    function flatten(value) {
        if (Array.isArray(value)) value.forEach(flatten);
        else if (value && Array.isArray(value.alerts)) value.alerts.forEach(flatten);
        else if (value && typeof value === 'object' && value.dependency && value.security_vulnerability) flattened.push(value);
        else fail('Unexpected Dependabot JSON schema; expected an alert array or paginated arrays');
    }
    documents.forEach(flatten);
    const seen = new Set();
    for (const raw of flattened) {
        if ((raw.state && raw.state !== 'open') || raw.dependency.package?.ecosystem !== 'npm' || raw.security_advisory?.withdrawn_at) continue;
        const manifest = raw.dependency.manifest_path;
        const name = raw.dependency.package.name;
        if (!manifest || !name || !raw.security_vulnerability.vulnerable_version_range) fail('Dependabot alert is missing its manifest, package, or vulnerable range');
        validateName(name);
        // GitHub manifest paths are POSIX and relative to the checkout root.
        if (path.posix.isAbsolute(manifest) || manifest.split('/').includes('..') || manifest.includes('\\')) fail(`Unsafe Dependabot manifest path: ${manifest}`);
        const identity = `${raw.number || raw.security_advisory?.ghsa_id}:${manifest}:${name}:${raw.security_vulnerability.vulnerable_version_range}`;
        if (seen.has(identity)) continue; seen.add(identity);
        const absolute = path.resolve(gitRoot || root, manifest);
        const item = { number: raw.number || null, name, manifest,
            severity: severity(raw.security_vulnerability.severity || raw.security_advisory?.severity),
            range: raw.security_vulnerability.vulnerable_version_range,
            firstPatched: raw.security_vulnerability.first_patched_version?.identifier || null,
            ghsa: raw.security_advisory?.ghsa_id || null, url: raw.html_url || null,
            source: 'github', status: 'unmapped', extraRanges: [] };
        for (const vulnerability of raw.security_advisory?.vulnerabilities || []) {
            if (vulnerability.package?.ecosystem === 'npm' && vulnerability.package.name === name && vulnerability.vulnerable_version_range)
                item.extraRanges.push(vulnerability.vulnerable_version_range);
        }
        if (!inside(root, absolute)) item.status = 'out_of_scope';
        else {
            const context = owners.get(path.dirname(absolute));
            if (context && ['package.json', ...locks].includes(path.basename(absolute))) {
                context.gh.push(item); item.project = context.name;
            } else item.reason = 'Manifest was not discovered (deleted, excluded, unsupported, or inside a nested repository).';
        }
        report.githubAlerts.push(item);
    }
}

function npmArgs(context, args) {
    return [...args, '--prefix', context.directory, '--global=false',
        ...(context.workspace ? ['--workspaces', '--include-workspace-root'] : ['--workspaces=false']),
        '--include=dev', '--include=optional', '--include=peer'];
}
function auditItems(documents, modernYarn = false) {
    const items = [];
    let valid = false;
    function advisory(value) {
        if (!value || !value.module_name || !value.vulnerable_versions) fail('Malformed audit advisory');
        items.push({ source: 'audit', name: value.module_name, severity: severity(value.severity),
            range: value.vulnerable_versions, patchedRange: value.patched_versions || null,
            id: value.github_advisory_id || value.id || value.url, url: value.url || null });
    }
    for (const doc of documents) {
        if (doc.error || doc.type === 'error') fail(`Audit service error: ${JSON.stringify(doc.error || doc.data)}`);
        if (doc.audit) {
            // npm audit fix wraps its report in the install summary.
            items.push(...auditItems([doc.audit])); valid = true;
        } else if (doc.vulnerabilities && typeof doc.vulnerabilities === 'object' && !Array.isArray(doc.vulnerabilities)) {
            valid = true;
            for (const [key, value] of Object.entries(doc.vulnerabilities)) {
                if (!value.range) fail(`Missing audit vulnerability range for ${key}`);
                items.push({ source: 'audit', name: value.name || key, severity: severity(value.severity),
                    range: value.range, fixAvailable: value.fixAvailable ?? null,
                    id: `dependency:${key}`, via: value.via || [] });
            }
        } else if (doc.advisories && typeof doc.advisories === 'object' && !Array.isArray(doc.advisories)) {
            valid = true; Object.values(doc.advisories).forEach(advisory);
        } else if (doc.type === 'auditAdvisory') { valid = true; advisory(doc.data.advisory); }
        else if (doc.type === 'auditSummary' && doc.data?.vulnerabilities) valid = true;
        else if (modernYarn && doc.value && doc.children?.['Vulnerable Versions'] && doc.children.Severity) {
            valid = true;
            items.push({ source: 'audit', name: doc.value, severity: severity(doc.children.Severity),
                range: doc.children['Vulnerable Versions'], id: doc.children.ID, url: doc.children.URL || null });
        } else if (modernYarn && doc.type === 'info' && doc.data === 'No audit suggestions') valid = true;
    }
    if (!valid) fail('Audit returned an unsupported/empty schema; cleanliness could not be verified');
    for (const item of items) validateName(item.name);
    return items;
}
async function audit(context, label) {
    let args;
    if (context.manager === 'npm') args = npmArgs(context, ['audit', '--json', '--audit-level=low', '--package-lock-only']);
    else if (context.manager === 'pnpm') args = ['audit', '--json'];
    else if (semver.major(context.version) === 1) args = ['audit', '--json', '--non-interactive'];
    else args = ['npm', 'audit', '--all', '--recursive', '--json',
        ...(semver.major(context.version) >= 4 ? ['--no-deprecations'] : [])];
    const result = await run(context.manager, args, context.directory, label);
    const maximum = context.manager === 'yarn' && semver.major(context.version) === 1 ? 31 : 1;
    if (result.code === null || result.code < 0 || result.code > maximum) checked(result, label);
    let documents;
    try { documents = jsonDocuments(result.stdout); }
    catch (error) { fail(`${label}: ${error.message}; ${clean(result.stderr).slice(-1000)}`); }
    const items = auditItems(documents, context.manager === 'yarn' && semver.major(context.version) >= 4);
    if (result.code !== 0 && !items.length) fail(`${label} exited ${result.code} without a valid vulnerability report`);
    return items;
}

function addVersion(inventory, name, version, location) {
    if (!semver.valid(version)) { inventory.unknown.push(`${name}@${version}`); return; }
    if (!inventory.packages[name]) inventory.packages[name] = [];
    if (!inventory.packages[name].includes(version)) inventory.packages[name].push(version);
    if (location) inventory.locations[location] = { name, version };
}
async function inventory(context) {
    const result = { available: false, packages: Object.create(null), locations: Object.create(null), unknown: [] };
    if (!regular(path.join(context.directory, context.lock))) { result.reason = 'No native lockfile exists'; return result; }
    if (context.manager === 'npm') {
        const lock = readJson(path.join(context.directory, context.lock));
        if (lock.packages && typeof lock.packages === 'object') {
            for (const [location, data] of Object.entries(lock.packages)) {
                if (!location.includes('node_modules/') || data.link) continue;
                const name = data.name || location.split('node_modules/').pop();
                addVersion(result, name, data.version, location);
            }
        } else if (lock.lockfileVersion === 1 && lock.dependencies) {
            function walk(dependencies) {
                for (const [name, data] of Object.entries(dependencies || {})) {
                    if (!String(data.version).startsWith('file:')) {
                        const alias = String(data.version).match(/^npm:(.+)@([^@]+)$/);
                        addVersion(result, alias ? alias[1] : name, alias ? alias[2] : data.version);
                    }
                    walk(data.dependencies);
                }
            }
            walk(lock.dependencies);
        } else fail(`Unsupported npm lockfile schema in ${context.name}`);
    } else if (context.manager === 'pnpm') {
        const args = [...(context.workspace ? ['--recursive'] : []), 'list', '--depth', 'Infinity', '--json', '--lockfile-only'];
        const data = jsonOutput(await run('pnpm', args, context.directory, 'Read resolved pnpm dependency versions'), 'pnpm list --lockfile-only');
        if (!Array.isArray(data)) fail('Unexpected pnpm dependency inventory schema');
        function walk(dependencies) {
            for (const [name, value] of Object.entries(dependencies || {})) {
                if (!/^(?:link:|file:|workspace:)/.test(value.version || '')) addVersion(result, value.name || name, value.version);
                for (const section of sections) walk(value[section]);
            }
        }
        for (const project of data) for (const section of sections) walk(project[section]);
    } else if (semver.major(context.version) === 1) {
        const data = jsonDocuments(checked(await run('yarn', ['list', '--json', '--depth=999999', '--non-interactive'], context.directory,
            'Read resolved Yarn dependency versions'), 'yarn list'));
        let valid = false;
        function walk(trees) {
            for (const tree of trees || []) {
                if (tree.shadow) continue; // duplicate requirement, not another resolved package
                const entry = tree.name?.match(/^(.+)@([^@]+)$/);
                if (entry) addVersion(result, entry[1], entry[2]);
                else result.unknown.push(tree.name || '(unnamed Yarn tree entry)');
                walk(tree.children);
            }
        }
        for (const doc of data) if (doc.type === 'tree' && Array.isArray(doc.data?.trees)) { valid = true; walk(doc.data.trees); }
        if (!valid) fail('Unexpected Yarn Classic dependency inventory schema');
    } else {
        const data = jsonDocuments(checked(await run('yarn', ['info', '--all', '--recursive', '--json'], context.directory,
            'Read resolved Yarn dependency versions'), 'yarn info'));
        for (const doc of data) {
            const entry = doc.value?.match(/^((?:@[^/]+\/)?[^@]+)@(.+)$/);
            if (entry && /^(?:npm:|virtual:.*#npm:|patch:)/.test(entry[2]))
                addVersion(result, entry[1], doc.children?.Version || entry[2].replace(/^npm:/, ''));
            else if (doc.value && !/@(?:workspace|portal|link|file):/.test(doc.value)) result.unknown.push(doc.value);
            else if (!doc.value) fail('Unexpected Yarn dependency inventory schema');
        }
    }
    result.available = result.unknown.length === 0;
    if (!result.available) result.reason = `Unrecognized dependency identities: ${result.unknown.slice(0, 5).join(', ')}`;
    return result;
}
function dependency(name, spec, directory) {
    if (typeof spec !== 'string') return null;
    try {
        const parsed = npa.resolve(name, spec, directory);
        const value = parsed.type === 'alias' ? parsed.subSpec : parsed;
        if (!['range', 'version'].includes(value.type) || !normalizedRange(value.fetchSpec)) return null;
        return { name: value.name, range: value.fetchSpec, alias: parsed.type === 'alias' };
    } catch { return null; }
}
function ghStatus(context, resolved) {
    for (const item of context.gh) {
        const ranges = [item.range, ...item.extraRanges].map(normalizedRange);
        if (!resolved.available || ranges.some(range => !range)) { item.status = 'unverified'; continue; }
        const versions = resolved.packages[item.name] || [];
        item.versions = versions;
        if (versions.some(version => ranges.some(range => semver.satisfies(version, range, { includePrerelease: true })))) item.status = 'vulnerable';
        else {
            // A declaration in a publishing/metadata manifest may not participate
            // in this lockfile. Do not claim it is resolved just because absent.
            const file = path.resolve(gitRoot || root, item.manifest);
            const member = context.members.find(value => value.file === file);
            const declarations = member ? [...sections, 'peerDependencies'].flatMap(section => Object.entries(readJson(file)[section] || {})) : [];
            const relevant = declarations.map(([name, spec]) => dependency(name, spec, path.dirname(file))).filter(value => value?.name === item.name);
            if (relevant.some(value => !versions.some(version => semver.satisfies(version, value.range)) &&
                ranges.some(range => semver.intersects(value.range, range)))) item.status = 'unverified';
            else item.status = versions.length ? 'resolved' : 'absent';
        }
    }
}
function groups(context, findings) {
    const result = new Map();
    for (const item of [...context.gh, ...findings]) {
        if (!result.has(item.name)) result.set(item.name, []);
        result.get(item.name).push(item);
    }
    return result;
}
function needsFix(records, resolved) {
    return records.some(item => selected(item) && (item.source === 'github' ?
        ['vulnerable', 'unverified'].includes(item.status) :
        (!resolved.available || (resolved.packages[item.name] || []).some(version => {
            const range = normalizedRange(item.range); return !range || semver.satisfies(version, range, { includePrerelease: true });
        }))));
}
const registryCache = new Map();
async function registryField(context, spec, field) {
    let args;
    if (context.manager === 'yarn') {
        args = semver.major(context.version) === 1 ? ['info', spec, field, '--json', '--non-interactive'] :
            ['npm', 'info', spec, '--fields', field, '--json'];
    } else args = ['view', spec, field, '--json', ...(context.manager === 'npm' ? ['--workspaces=false'] : [])];
    const label = `Read ${field} for ${spec} from the configured ${context.manager} registry`;
    const text = checked(await run(context.manager, args, context.directory, label), label);
    if (!text.trim() && field === 'engines') return {};
    let data;
    try { data = JSON.parse(text); }
    catch {
        const documents = jsonDocuments(text);
        if (documents.length !== 1) fail(`Unexpected registry response for ${spec}`);
        data = documents[0];
    }
    if (data?.error || data?.type === 'error') fail(`Registry lookup failed for ${spec}: ${JSON.stringify(data)}`);
    if (context.manager === 'yarn') return semver.major(context.version) === 1 ? data.data : data[field] || (field === 'engines' ? {} : null);
    return data;
}
async function safeVersion(context, name, baselines, records) {
    // Check every advisory for this package, including other affected branches
    // and severities. GitHub's first patch alone is not a complete safe range.
    const ranges = records.flatMap(item => [item.range, ...(item.extraRanges || [])]).map(normalizedRange);
    if (ranges.some(value => !value)) return { reason: 'An advisory range cannot be interpreted safely' };
    if (records.some(item => item.source === 'github' && !item.firstPatched)) return { reason: 'GitHub reports no published patched version' };
    if (!baselines.length || baselines.some(value => !semver.valid(value))) return { reason: 'No reliable current version is available' };
    const key = `${context.directory}\0${name}`;
    if (!registryCache.has(key)) {
        const data = await registryField(context, name, 'versions');
        const versions = typeof data === 'string' ? [data] : data;
        if (!Array.isArray(versions)) fail(`Unexpected registry version response for ${name}`);
        registryCache.set(key, versions.filter(value => semver.valid(value) && !semver.prerelease(value)).sort(semver.compare));
    }
    const baseline = [...baselines].sort(semver.rcompare)[0];
    const safe = registryCache.get(key).filter(version => semver.gte(version, baseline) &&
        ranges.every(range => !semver.satisfies(version, range, { includePrerelease: true })) &&
        records.every(item => !item.patchedRange || (normalizedRange(item.patchedRange) &&
            semver.satisfies(version, normalizedRange(item.patchedRange)))));
    const candidates = safe.filter(version => opt.allowMajor || baselines.every(base => semver.satisfies(version, `^${base}`)));
    if (!candidates.length) return { reason: safe.length ? 'A breaking release requires --allow-major' : 'No stable published version satisfies all known advisories' };
    for (const version of candidates) {
        const engines = await registryField(context, `${name}@${version}`, 'engines');
        if (!engines?.node || (normalizedRange(engines.node) && semver.satisfies(process.versions.node, engines.node))) return { version };
    }
    return { reason: 'Patched versions do not support the active Node.js version' };
}
function writeJson(file, data) {
    regular(file);
    const original = fs.readFileSync(file, 'utf8');
    const newline = original.includes('\r\n') ? '\r\n' : '\n';
    const indent = original.match(/\r?\n([\t ]+)"/)?.[1] || '  ';
    const trailing = /\r?\n$/.test(original) ? newline : '';
    const content = `${original.startsWith('\uFEFF') ? '\uFEFF' : ''}${JSON.stringify(data, null, indent).replace(/\n/g, newline)}${trailing}`;
    const temporary = `${file}.ghas-${process.pid}.tmp`;
    const fd = fs.openSync(temporary, 'wx', fs.statSync(file).mode & 0o777);
    try { fs.writeFileSync(fd, content); fs.closeSync(fd); fs.renameSync(temporary, file); }
    catch (error) { try { fs.closeSync(fd); } catch { /* closed */ } if (exists(temporary)) fs.unlinkSync(temporary); throw error; }
}
async function directPlans(context, grouped, resolved, apply) {
    const localNames = new Set(context.members.map(member => member.data.name).filter(Boolean));
    let changed = false;
    for (const member of context.members) {
        if (!member.file) continue;
        const data = readJson(member.file);
        let memberChanged = false;
        for (const section of sections) {
            for (const [name, spec] of Object.entries(data[section] || {})) {
                const parsed = dependency(name, spec, path.dirname(member.file));
                if (!parsed || (!parsed.alias && localNames.has(name) && context.workspace)) continue;
                const records = grouped.get(parsed.name);
                if (!records || !needsFix(records, resolved)) continue;
                const installed = (resolved.packages[parsed.name] || []).filter(version => semver.satisfies(version, parsed.range));
                const baseline = installed.length ? installed.sort(semver.rcompare)[0] : semver.minVersion(parsed.range)?.version;
                const fix = await safeVersion(context, parsed.name, baseline ? [baseline] : [], records);
                if (!fix.version) { context.notes.push(`${relative(member.file)}: ${name}: ${fix.reason}`); continue; }
                const prefix = /^[~^]/.test(parsed.range) ? parsed.range[0] : '';
                const nextRange = `${prefix}${fix.version}`;
                const next = parsed.alias ? `npm:${parsed.name}@${nextRange}` : nextRange;
                if (next === spec) continue;
                context.changes.push({ type: 'dependency', file: relative(member.file), section, name,
                    from: spec, to: next, applied: apply });
                log(`[${context.name}] ${apply ? 'Update' : 'Plan'} ${name}: ${spec} -> ${next} (${relative(member.file)})`);
                if (apply) { data[section][name] = next; memberChanged = true; changed = true; }
            }
        }
        if (memberChanged) writeJson(member.file, data);
    }
    return changed;
}

function snapshot(context, index) {
    const directory = path.join(reportDir, 'backups', String(index + 1).padStart(3, '0'));
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    const files = new Set(context.members.map(member => member.file).filter(Boolean));
    for (const name of [...locks, 'package.json', 'pnpm-workspace.yaml', '.npmrc', '.yarnrc', '.yarnrc.yml', '.pnp.js', '.pnp.cjs',
        '.pnp.loader.mjs', '.yarn/install-state.gz', '.yarn/build-state.yml'])
        files.add(path.join(context.directory, name));
    const entries = [];
    for (const file of files) {
        const present = regular(file);
        const missingParents = [];
        let parent = path.dirname(file);
        while (!exists(parent)) { missingParents.push(parent); parent = path.dirname(parent); }
        const entry = { file, existed: present, mode: present ? fs.statSync(file).mode & 0o777 : null,
            backup: present ? path.join(directory, `${entries.length}.original`) : null, missingParents };
        if (present) { fs.copyFileSync(file, entry.backup); fs.chmodSync(entry.backup, 0o600); }
        entries.push(entry);
    }
    fs.writeFileSync(path.join(directory, 'index.json'), JSON.stringify(entries, null, 2), { mode: 0o600 });
    context.backup = path.relative(reportDir, directory);
    return entries;
}
function restore(entries) {
    for (const entry of entries) {
        regular(entry.file);
        if (entry.existed) {
            fs.mkdirSync(path.dirname(entry.file), { recursive: true });
            if (!exists(entry.file) || !fs.readFileSync(entry.backup).equals(fs.readFileSync(entry.file)))
                fs.copyFileSync(entry.backup, entry.file);
            if ((fs.statSync(entry.file).mode & 0o777) !== entry.mode) fs.chmodSync(entry.file, entry.mode);
        }
        else if (exists(entry.file)) { regular(entry.file); fs.unlinkSync(entry.file); }
    }
    const parents = [...new Set(entries.flatMap(entry => entry.missingParents))].sort((a, b) => b.length - a.length);
    for (const directory of parents) {
        if (exists(directory) && fs.lstatSync(directory).isDirectory() && !fs.readdirSync(directory).length) fs.rmdirSync(directory);
    }
}
function changedFiles(entries) {
    return entries.filter(entry => entry.existed ? (!exists(entry.file) ||
        !fs.readFileSync(entry.backup).equals(fs.readFileSync(entry.file))) : exists(entry.file)).map(entry => relative(entry.file));
}
async function install(context, label) {
    let args;
    if (context.manager === 'npm') args = npmArgs(context, ['install', '--ignore-scripts', '--no-audit', '--no-fund', ...(opt.install ? [] : ['--package-lock-only'])]);
    else if (context.manager === 'pnpm') args = ['install', '--ignore-scripts', '--no-frozen-lockfile', ...(opt.install ? [] : ['--lockfile-only'])];
    else if (semver.major(context.version) === 1) args = ['install', '--ignore-scripts', '--non-interactive'];
    else if (semver.major(context.version) === 2) args = ['install', '--skip-builds'];
    else args = ['install', `--mode=${opt.install ? 'skip-build' : 'update-lockfile'}`];
    checked(await run(context.manager, args, context.directory, label,
        { YARN_ENABLE_IMMUTABLE_INSTALLS: 'false', YARN_ENABLE_SCRIPTS: 'false', NODE_ENV: 'development', npm_config_production: 'false' }), label);
    if (!regular(path.join(context.directory, context.lock))) fail(`${label} did not produce the expected ${context.lock}`);
}
async function nativeFix(context, grouped) {
    if (context.manager === 'npm') {
        const result = await run('npm', npmArgs(context, ['audit', 'fix', '--json', '--ignore-scripts', '--no-fund',
            ...(opt.install ? [] : ['--package-lock-only'])]), context.directory, 'Apply npm audit fixes within declared ranges');
        // npm exits 1 when vulnerabilities remain; installation/API errors must
        // never be treated as a successful partial remediation.
        if (result.code !== 0 && result.code !== 1) checked(result, 'npm audit fix');
        auditItems(jsonDocuments(result.stdout));
        return true;
    }
    const names = [...grouped.keys()].filter(name => grouped.get(name).some(selected));
    if (context.manager === 'pnpm' && names.length) {
        const args = [...(context.workspace ? ['--recursive', '--include-workspace-root'] : []), 'update',
            ...names, '--depth', 'Infinity', '--no-save', '--ignore-scripts', ...(opt.install ? [] : ['--lockfile-only'])];
        checked(await run('pnpm', args, context.directory, 'Refresh affected pnpm packages within declared ranges'), 'pnpm update');
        return true;
    }
    if (context.manager === 'yarn') context.notes.push('Yarn transitive fixes use --allow-overrides; existing resolutions are preserved.');
    return false;
}
function existingRule(data, name) {
    if (!data || typeof data !== 'object') return false;
    return Object.entries(data).some(([key, value]) => key === name || key.startsWith(`${name}@`) ||
        key.endsWith(`/${name}`) || existingRule(value, name));
}
async function overrides(context, grouped, resolved, apply) {
    if (!opt.allowOverrides) return false;
    if (context.manager === 'pnpm') {
        if (!opt.allowMajor) { context.notes.push('pnpm audit --fix can introduce breaking overrides; it requires both --allow-overrides and --allow-major.'); return false; }
        const file = path.join(context.directory, 'package.json');
        const yaml = path.join(context.directory, 'pnpm-workspace.yaml');
        const configured = (exists(file) && readJson(file).pnpm?.overrides) ||
            (exists(yaml) && /^\s*["']?overrides["']?\s*:/m.test(fs.readFileSync(yaml, 'utf8')));
        if (configured) { context.notes.push('Existing pnpm overrides retained; adjust them manually if they block fixes.'); return false; }
        if (!apply) { context.changes.push({ type: 'pnpm-audit-overrides', applied: false }); return false; }
        const result = await run('pnpm', ['audit', '--fix', '--json'], context.directory, 'Generate pnpm audit overrides');
        if (![0, 1].includes(result.code)) checked(result, 'pnpm audit --fix');
        const docs = jsonDocuments(result.stdout);
        if (docs.some(doc => doc.error)) fail(`pnpm audit --fix failed: ${JSON.stringify(docs)}`);
        context.changes.push({ type: 'pnpm-audit-overrides', applied: true });
        return true;
    }
    if (!resolved.available) { context.notes.push('Cannot generate overrides without a complete dependency inventory.'); return false; }
    const file = path.join(context.directory, 'package.json');
    if (!regular(file)) return false;
    const data = readJson(file);
    const field = context.manager === 'npm' ? 'overrides' : 'resolutions';
    let changed = false;
    for (const [name, records] of grouped) {
        if (!needsFix(records, resolved)) continue;
        const baselines = resolved.packages[name] || [];
        if (!baselines.length) continue;
        if (existingRule(data[field], name)) { context.notes.push(`Existing ${field} rule for ${name} retained for manual review.`); continue; }
        if (context.manager === 'npm' && [...sections, 'peerDependencies'].some(section => Object.hasOwn(data[section] || {}, name))) {
            context.notes.push(`Skipped override for root dependency ${name} to avoid npm EOVERRIDE; upgrade its declaration/parent instead.`); continue;
        }
        const fix = await safeVersion(context, name, baselines, records);
        if (!fix.version) { context.notes.push(`${name} override: ${fix.reason}`); continue; }
        context.changes.push({ type: field, file: relative(file), name, to: fix.version, applied: apply });
        log(`[${context.name}] ${apply ? 'Add' : 'Plan'} ${field}: ${name}@${fix.version}`);
        if (apply) { if (!data[field]) data[field] = {}; data[field][name] = fix.version; changed = true; }
    }
    if (changed) writeJson(file, data);
    return changed;
}

async function processProject(context, index) {
    let backup = null;
    try {
        // Some read commands (notably Yarn's restoreInstallState) create local
        // install metadata. Snapshot before inspecting as well as before fixing.
        backup = snapshot(context, index);
        let resolved = await inventory(context);
        let findings = [];
        if (exists(path.join(context.directory, context.lock))) findings = await audit(context, 'Audit dependencies before remediation');
        else context.notes.push('No lockfile: --apply will create the native lockfile before auditing; dry-run cannot fully verify this project.');
        context.before = { audit: findings, inventory: resolved };
        ghStatus(context, resolved);
        context.githubBefore = context.gh.map(item => ({ number: item.number, name: item.name, status: item.status }));
        if (!opt.apply) {
            const grouped = groups(context, findings);
            await directPlans(context, grouped, resolved, false);
            await overrides(context, grouped, resolved, false);
            restore(backup);
            context.after = context.before;
            context.status = 'dry-run';
            return;
        }
        if (!exists(path.join(context.directory, context.lock))) {
            await install(context, 'Create missing native lockfile');
            resolved = await inventory(context);
            findings = await audit(context, 'Audit newly resolved dependencies');
            context.before = { audit: findings, inventory: resolved };
            ghStatus(context, resolved);
        }
        const grouped = groups(context, findings);
        if ([...grouped.values()].some(records => needsFix(records, resolved))) {
            if (await nativeFix(context, grouped)) { resolved = await inventory(context); ghStatus(context, resolved); }
            if (await directPlans(context, grouped, resolved, true)) {
                await install(context, 'Resolve patched direct dependencies');
                resolved = await inventory(context); ghStatus(context, resolved);
            }
            if (await overrides(context, grouped, resolved, true)) {
                await install(context, 'Resolve transitive dependency overrides');
                resolved = await inventory(context);
            }
        }
        if (opt.install) { await install(context, 'Synchronize installed dependencies'); resolved = await inventory(context); }
        const after = await audit(context, 'Verify dependencies after remediation');
        ghStatus(context, resolved);
        context.after = { audit: after, inventory: resolved };
        context.changedFiles = changedFiles(backup);
        context.status = 'verified';
    } catch (error) {
        if (backup) {
            try { restore(backup); context.rolledBack = true; log(`[${context.name}] Restored dependency files from backup.`); }
            catch (restoreError) { context.errors.push(`Rollback failed: ${restoreError.message}. Backups: ${context.backup}`); }
        }
        context.errors.push(clean(error.message));
        context.status = 'error';
        context.after = context.before || null;
        if (context.before) ghStatus(context, context.before.inventory);
        for (const change of context.changes) if (change.applied) change.rolledBack = Boolean(context.rolledBack);
        log(`[${context.name}] Error: ${error.message}`);
        if (interrupted) throw error;
    }
}

async function main() {
    if (!argumentsFrom(invocation.args)) return 0;
    tooling();
    const cwd = process.cwd();
    const candidate = opt.root ? path.resolve(opt.root) : cwd;
    if (!exists(candidate) || !fs.statSync(candidate).isDirectory()) fail(`Root directory does not exist: ${candidate}`);
    root = fs.realpathSync(candidate);
    if (which('git')) {
        const result = await run('git', ['rev-parse', '--show-toplevel'], root, 'Locate Git checkout');
        if (result.code === 0) {
            gitRoot = fs.realpathSync(result.stdout.trim());
            if (!opt.root) root = gitRoot;
            if (opt.apply && !opt.allowDirty) {
                const status = checked(await run('git', ['status', '--porcelain=v1', '-z', '--untracked-files=normal', '--', '.'], root,
                    'Check checkout for existing changes'), 'git status');
                if (status.length) fail('The checkout has existing changes. Commit/stash them, or use --allow-dirty to preserve the starting files in backups.');
            }
        }
    }
    reportDir = opt.reportDir ? path.resolve(opt.reportDir) : fs.mkdtempSync(path.join(os.tmpdir(), 'ghas-npm-fix-'));
    if (exists(reportDir)) {
        if (fs.lstatSync(reportDir).isSymbolicLink() || !fs.statSync(reportDir).isDirectory() || fs.readdirSync(reportDir).length)
            fail('--report-dir must be a new or empty directory, not a symlink');
    } else fs.mkdirSync(reportDir, { recursive: true, mode: 0o700 });
    reportDir = fs.realpathSync(reportDir);
    if (reportDir === root || inside(reportDir, root)) fail('--report-dir must not contain --root');
    fs.mkdirSync(path.join(reportDir, 'logs'), { mode: 0o700 });
    report = { schemaVersion: 1, startedAt: new Date().toISOString(), root, repository: opt.repo,
        mode: opt.apply ? 'apply' : 'dry-run', severity: opt.severity, node: process.versions.node,
        projects: [], githubAlerts: [], warnings: [], errors: [], commands: [] };
    log(`Mode: ${report.mode}; root: ${root}; report: ${path.join(reportDir, 'report.json')}`);
    if (opt.apply) {
        const key = crypto.createHash('sha256').update(root).digest('hex').slice(0, 24);
        const directory = path.join(os.tmpdir(), `ghas-npm-fix-${process.getuid?.() ?? 'user'}-${key}.lock`);
        try { fs.mkdirSync(directory, { mode: 0o700 }); }
        catch (error) { if (error.code === 'EEXIST') fail(`Another apply run holds ${directory}. If a previous process was killed, inspect its owner.json and remove the stale directory before retrying.`); throw error; }
        lockDir = directory;
        fs.writeFileSync(path.join(lockDir, 'owner.json'), JSON.stringify({ pid: process.pid, root, reportDir }), { mode: 0o600 });
    }
    const { contexts, owners } = await discover();
    report.projects = contexts;
    for (const context of contexts) {
        log(`Project: ${context.name} (${context.manager} ${context.version}; ${context.members.length} manifest${context.members.length === 1 ? '' : 's'})`);
        if (opt.list) for (const member of context.members) if (member.file) log(`  ${relative(member.file)}`);
    }
    if (opt.list) return 0;
    await githubAlerts(owners);
    for (let i = 0; i < contexts.length; i++) await processProject(contexts[i], i);
    let commandFailed = false;
    if (opt.apply && !contexts.some(context => context.errors.length)) {
        for (const command of opt.verify) {
            try {
                const script = "$ErrorActionPreference = 'Stop'\n$PSNativeCommandUseErrorActionPreference = $true\n$global:LASTEXITCODE = 0\n" +
                    command + '\nif (-not $?) { exit 1 }\nexit $LASTEXITCODE\n';
                const encoded = Buffer.from(script, 'utf16le').toString('base64');
                checked(await run(invocation.verificationShell,
                    ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', encoded], root,
                    `Run verification: ${command}`), 'Verification command');
            }
            catch (error) { report.errors.push(clean(error.message)); commandFailed = true; if (interrupted) throw error; }
        }
    } else if (opt.verify.length) report.warnings.push('Verification commands run only with --apply after all package-manager operations succeed.');
    const unresolvedGithub = report.githubAlerts.filter(item => selected(item) && ['vulnerable', 'unmapped'].includes(item.status));
    const unverifiedGithub = report.githubAlerts.filter(item => selected(item) && item.status === 'unverified');
    const auditRemaining = contexts.flatMap(context => context.after?.audit || []).filter(selected);
    const incomplete = contexts.some(context => context.status === 'error' || !context.after?.inventory.available);
    report.summary = { projects: contexts.length, changedFiles: contexts.flatMap(context => context.changedFiles),
        githubRemaining: unresolvedGithub.length, githubUnverified: unverifiedGithub.length,
        auditRemaining: auditRemaining.length, verificationFailed: commandFailed };
    for (const context of contexts) for (const note of [...new Set(context.notes)]) log(`[${context.name}] ${note}`);
    for (const alert of [...unresolvedGithub, ...unverifiedGithub]) log(`Dependabot #${alert.number ?? '?'}: ${alert.name} (${alert.manifest}): ${alert.status}`);
    log(`Projects: ${contexts.length}; changed files: ${report.summary.changedFiles.length}; selected audit findings: ${auditRemaining.length}; GitHub remaining: ${unresolvedGithub.length}; GitHub unverified: ${unverifiedGithub.length}.`);
    if (incomplete || unverifiedGithub.length || commandFailed) return 2;
    return unresolvedGithub.length || auditRemaining.length ? 1 : 0;
}

(async () => {
    let code = 2;
    try { await launchReady; code = await main(); }
    catch (error) { log(`Error: ${error.message}`); if (report) report.errors.push(clean(error.message)); }
    finally {
        completing = true; control.close(); process.stdin.destroy();
        if (lockDir) fs.rmSync(lockDir, { recursive: true, force: true });
        if (interrupted) code = interrupted;
        if (report) {
            report.finishedAt = new Date().toISOString(); report.exitCode = code;
            report.projects = report.projects.map(context => ({ ...context,
                members: context.members.map(member => member.file ? relative(member.file) : '(workspace root without package.json)') }));
            // Manifest contents can contain private registry URLs; redact the
            // entire serialized report as well as command logs.
            try {
                fs.writeFileSync(path.join(reportDir, 'report.json'), `${clean(JSON.stringify(report, null, 2))}\n`, { mode: 0o600 });
                log(`Report and command logs: ${reportDir}`);
            } catch (error) { log(`Cannot write report: ${error.message}`); code = 2; }
        }
        // Also clean up when the PowerShell host exits before its own finally.
        // This engine is loaded from an exclusively created temporary .cjs file.
        if (/^ghas-fix-[a-f0-9]{32}\.cjs$/.test(path.basename(__filename))) {
            try { fs.unlinkSync(__filename); }
            catch (error) { if (error.code !== 'ENOENT') log(`Cannot remove temporary engine: ${error.message}`); }
        }
        process.exitCode = code;
    }
})();
'@

$TaskEnginePath = $null
$TaskProcess = $null
$TaskExitCode = 2
$TaskStarted = $false

try {
    $TaskNodeCommand = Get-Command node -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $TaskNodeCommand) { throw 'Node.js 18 or newer is required.' }
    $TaskLocation = Get-Location
    if ($TaskLocation.Provider.Name -ne 'FileSystem') {
        throw 'Run from a filesystem directory, or Set-Location to a repository first.'
    }

    $TaskEngineArguments = [System.Collections.Generic.List[string]]::new()
    foreach ($TaskValueOption in @(
        @('--repo', $Repo), @('--root', $Root), @('--hostname', $GitHubHost),
        @('--alerts-file', $AlertsFile), @('--severity', $Severity),
        @('--report-dir', $ReportDirectory), @('--timeout', [string] $TimeoutSeconds)
    )) {
        if (-not [string]::IsNullOrEmpty($TaskValueOption[1])) {
            $TaskEngineArguments.Add($TaskValueOption[0])
            $TaskEngineArguments.Add($TaskValueOption[1])
        }
    }
    foreach ($TaskSwitchOption in @(
        @('--audit-only', $AuditOnly), @('--apply', $Apply), @('--dry-run', $DryRun),
        @('--allow-major', $AllowMajor), @('--allow-overrides', $AllowOverrides),
        @('--allow-dirty', $AllowDirty), @('--install', $Install),
        @('--include-generated', $IncludeGenerated), @('--list-projects', $ListProjects)
    )) {
        if ($TaskSwitchOption[1]) { $TaskEngineArguments.Add($TaskSwitchOption[0]) }
    }
    foreach ($TaskGlob in $Exclude) {
        $TaskEngineArguments.Add('--exclude'); $TaskEngineArguments.Add($TaskGlob)
    }
    foreach ($TaskVerification in $VerifyCommand) {
        $TaskEngineArguments.Add('--verify-command'); $TaskEngineArguments.Add($TaskVerification)
    }
    $TaskShellName = if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' }
    $TaskInvocation = @{
        args = $TaskEngineArguments.ToArray()
        verificationShell = Join-Path $PSHOME $TaskShellName
    } | ConvertTo-Json -Depth 5 -Compress

    # Node's -e argument can exceed the Windows command-line length limit.
    # Write only public engine source to an exclusively created temporary file;
    # send all invocation data over stdin as JSON to preserve quoting/Unicode.
    $TaskEnginePath = Join-Path ([System.IO.Path]::GetTempPath()) ('ghas-fix-' + [guid]::NewGuid().ToString('N') + '.cjs')
    $TaskStream = [System.IO.File]::Open($TaskEnginePath, [System.IO.FileMode]::CreateNew,
        [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $TaskBytes = [System.Text.UTF8Encoding]::new($false).GetBytes($TaskEngineSource)
        $TaskStream.Write($TaskBytes, 0, $TaskBytes.Length)
    }
    finally { $TaskStream.Dispose() }

    $TaskStartInfo = [System.Diagnostics.ProcessStartInfo]::new()
    $TaskStartInfo.FileName = $TaskNodeCommand.Source
    $TaskStartInfo.WorkingDirectory = $TaskLocation.ProviderPath
    $TaskStartInfo.UseShellExecute = $false
    $TaskStartInfo.CreateNoWindow = $true
    $TaskStartInfo.RedirectStandardInput = $true
    $TaskStartInfo.RedirectStandardOutput = $true
    $TaskStartInfo.RedirectStandardError = $true
    $TaskStartInfo.StandardInputEncoding = [System.Text.UTF8Encoding]::new($false)
    $TaskStartInfo.StandardOutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $TaskStartInfo.StandardErrorEncoding = [System.Text.UTF8Encoding]::new($false)
    $TaskStartInfo.ArgumentList.Add($TaskEnginePath)
    $TaskProcess = [System.Diagnostics.Process]::new()
    $TaskProcess.StartInfo = $TaskStartInfo
    if (-not $TaskProcess.Start()) { throw 'Could not start the remediation engine.' }
    $TaskStarted = $true

    $TaskOutputRead = $TaskProcess.StandardOutput.ReadLineAsync()
    $TaskErrorRead = $TaskProcess.StandardError.ReadLineAsync()
    $TaskProcess.StandardInput.WriteLine($TaskInvocation)
    $TaskProcess.StandardInput.Flush()
    # Keep stdin open as a cancellation channel. Drain both streams live to avoid
    # deadlocks and preserve progress output throughout long package operations.
    while ($null -ne $TaskOutputRead -or $null -ne $TaskErrorRead -or -not $TaskProcess.HasExited) {
        if ($null -ne $TaskOutputRead -and $TaskOutputRead.IsCompleted) {
            $TaskLine = $TaskOutputRead.GetAwaiter().GetResult()
            if ($null -eq $TaskLine) { $TaskOutputRead = $null }
            else { Write-Output $TaskLine; $TaskOutputRead = $TaskProcess.StandardOutput.ReadLineAsync() }
        }
        if ($null -ne $TaskErrorRead -and $TaskErrorRead.IsCompleted) {
            $TaskLine = $TaskErrorRead.GetAwaiter().GetResult()
            if ($null -eq $TaskLine) { $TaskErrorRead = $null }
            else { [Console]::Error.WriteLine($TaskLine); $TaskErrorRead = $TaskProcess.StandardError.ReadLineAsync() }
        }
        [System.Threading.Thread]::Sleep(10)
    }
    $TaskProcess.WaitForExit()
    $TaskExitCode = $TaskProcess.ExitCode
}
catch {
    [Console]::Error.WriteLine('Error: ' + $_.Exception.Message)
    $TaskExitCode = 2
}
finally {
    if ($null -ne $TaskProcess) {
        if ($TaskStarted -and -not $TaskProcess.HasExited) {
            # Allow the engine to kill the active package process and restore its
            # transaction before falling back to terminating the process tree.
            try {
                $TaskProcess.StandardInput.WriteLine('cancel')
                $TaskProcess.StandardInput.Flush()
                if (-not $TaskProcess.WaitForExit(15000)) {
                    $TaskProcess.Kill($true)
                    $TaskProcess.WaitForExit(5000) | Out-Null
                    [Console]::Error.WriteLine('Engine required forced termination; inspect retained backups before retrying.')
                }
            }
            catch { try { $TaskProcess.Kill($true) } catch { <# Already stopped. #> } }
        }
        $TaskProcess.Dispose()
    }
    if ($null -ne $TaskEnginePath -and [System.IO.File]::Exists($TaskEnginePath)) {
        [System.IO.File]::Delete($TaskEnginePath)
    }
}
exit $TaskExitCode
