#Requires -Version 7.0

<#
.SYNOPSIS
Report unused npm dependency candidates throughout a monorepo.
.DESCRIPTION
PowerShell 7 entry point for the same analyzer used by bash/list_unused_packages.sh.
Standalone: no Bash, Python, jq, or Nx CLI is required. Uses Knip to inspect
imports, package scripts, binaries, tooling configuration, and workspace usage.
Preserves text/JSON/TSV reports, review classifications, and CI exit codes.

Requires Node.js >=18.18, standard npm, and a local Knip 5/6 installation,
KnipBin, or Download. Newer Knip versions may require newer Node versions.
Windows command shims use npm's bundled cross-spawn library. Yarn PnP uses the
project's Yarn runtime and locally installed Knip.

The script does not uninstall packages, modify manifests/lockfiles, or enable
Knip fix mode. Install the repository's dependencies before confirming findings.
Peer/type/optional/internal requirements, aliases, and incomplete resolution may
require review. Knip can load trusted repository configuration and plugins.

Downloads and reports stay outside the checkout. The embedded engine runs in
memory so no temporary engine file can become an accidental source entry.
.PARAMETER Root
Directory to scan; also accepts the first positional argument. Defaults to the
Git top level if available, otherwise the current filesystem directory.
.PARAMETER Workspace
Array of workspace name/path globs to report. Alias: Workspaces. Other discovered
workspaces remain in the analysis to preserve shared dependency usage.
.PARAMETER Exclude
Array of positive root-relative paths/globs to exclude from discovery and the
generated configuration. With an existing Knip config, configure exclusions there.
.PARAMETER IgnorePackage
Array of dependency name globs to suppress from the report. Alias: IgnorePackages.
.PARAMETER IncludeGenerated
Include build, dist, coverage, out, .next, .nuxt, .output, and target directories.
.PARAMETER ListProjects
List analysis roots and package.json manifests without requiring Knip.
.PARAMETER KnipBin
Explicit Knip JavaScript entry point or executable path.
.PARAMETER Download
If a local analyzer is unavailable, install the pinned Knip version in a temporary
tool directory outside the checkout, with lifecycle scripts disabled. Remove the
temporary tool after analysis. Does not install the repository's dependencies.
.PARAMETER KnipVersion
Exact Knip version for the optional download; default 5.73.4. A local analyzer
still takes precedence. Supported analyzer major versions are 5 and 6.
.PARAMETER ConfigFile
Explicit Knip configuration. Alias: Config. Requires a single analysis root.
.PARAMETER TimeoutSeconds
Timeout per external command in seconds; default 300. Alias: Timeout.
.PARAMETER Json
Print the full JSON report to stdout. Progress goes to stderr. JSON, text, and
TSV files are saved in the report directory regardless of this switch.
.PARAMETER ReportDirectory
New/empty report directory outside the checkout. Alias: ReportDir. Defaults
to a private temporary directory. Windows permissions follow directory ACLs.
.PARAMETER FailOnFindings
Return exit code 1 when removal candidates are found, for use in CI.
.PARAMETER Help
Show detailed help without requiring Node or Knip. Alias: h.
.NOTES
Exit codes: 0 = analysis completed, including findings; 1 = candidates with
FailOnFindings; 2 = error/incomplete verification; 130/143 = engine interrupted.
PowerShell parameter binding errors use the host's normal exit-code behavior.
Reports are retained after handled cancellation. Forced engine termination may
leave a temporary tool directory for manual cleanup.
.EXAMPLE
./list_unused_packages.ps1 -Root C:\work\repo -ListProjects
.EXAMPLE
./list_unused_packages.ps1 C:\work\repo -Download
.EXAMPLE
./list_unused_packages.ps1 -Root C:\work\repo -Workspace '@acme/*' -Json
.EXAMPLE
./list_unused_packages.ps1 -Root C:\work\repo -Exclude @('examples/**', 'fixtures/**') -Download
.EXAMPLE
./list_unused_packages.ps1 -Root C:\work\repo -IgnorePackage '@types/*' -Download -FailOnFindings
.LINK
../unused-packages.md
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Position = 0)] [string] $Root,
    [Alias('Workspaces')] [string[]] $Workspace = @(),
    [string[]] $Exclude = @(),
    [Alias('IgnorePackages')] [string[]] $IgnorePackage = @(),
    [switch] $IncludeGenerated,
    [switch] $ListProjects,
    [string] $KnipBin,
    [switch] $Download,
    [string] $KnipVersion = '5.73.4',
    [Alias('Config')] [string] $ConfigFile,
    [Alias('Timeout')] [int] $TimeoutSeconds = 300,
    [switch] $Json,
    [Alias('ReportDir')] [string] $ReportDirectory,
    [switch] $FailOnFindings,
    [Alias('h')] [switch] $Help
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($Help) {
    Get-Help -Name $PSCommandPath -Detailed
    exit 0
}

# Literal source, streamed to Node in memory. User arguments remain JSON data.
$TaskEngineSource = @'
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');
const { createInterface } = require('node:readline');
const windows = process.platform === 'win32';
let platformSpawn = spawn;
const invocation = globalThis.__ghasUnusedArguments;
let completing = false;

const HELP = `Usage: ./list_unused_packages.ps1 [-Root DIR] [-Download] [-Json]
Use Get-Help ./list_unused_packages.ps1 -Detailed for native PowerShell parameters.
This script reports dependency candidates; it never removes packages.
`;

const opt = { root: null, workspace: [], exclude: [], ignore: [], generated: false,
    list: false, knipBin: null, download: false, knipVersion: '5.73.4', config: null,
    timeout: 300, json: false, reportDir: null, failOnFindings: false };
const dependencySections = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
const hardIgnored = new Set(['.git', 'node_modules', '.yarn', '.pnpm-store', '.nx', '.turbo', '.cache', '.venv', 'venv']);
const generatedDirs = new Set(['dist', 'build', 'coverage', 'out', '.next', '.nuxt', '.output', 'target']);
const configNames = ['knip.json', 'knip.jsonc', '.knip.json', '.knip.jsonc', 'knip.js', 'knip.ts',
    'knip.config.js', 'knip.config.ts', 'knip.mjs', 'knip.config.mjs', 'knip.cjs', 'knip.config.cjs'];
const sourcePattern = '**/*.{js,jsx,cjs,mjs,ts,tsx,cts,mts,vue,svelte,astro,mdx}';
const excludedFiles = /^(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock(?:\..+)?\.yaml|yarn\.lock|bun\.lockb?|composer\.lock|Cargo\.lock|.*\.map)$/;
const supplementaryExtensions = /\.(?:json|jsonc|ya?ml|css|scss|sass|less|html|sh|bash|zsh|ps1|toml)$/i;
let root, reportDir, report, semver, match, npa;
let activeChild = null, interrupted = 0, commandNumber = 0, downloaded = null, toolDirectory = null;
const files = [], manifests = [], allWorkspaceNames = new Set();
const supplementaryText = new Map();
const secretValues = Object.entries(process.env).filter(([name, value]) =>
    /token|password|secret|authorization/i.test(name) && value && value.length >= 8).map(([, value]) => value);

function clean(value) {
    let result = String(value).replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '').replace(/[\x00-\x08\x0b-\x1f\x7f]/g, '')
        .replace(/(https?:\/\/)[^\s/@"'\\]+@/g, '$1[REDACTED]@');
    for (const secret of secretValues) result = result.split(secret).join('[REDACTED]');
    return result;
}
function log(message) { process.stderr.write(`${clean(message)}\n`); }
function fail(message) { throw new Error(message); }
function inside(base, file) {
    const value = path.relative(base, file);
    return !value || (value !== '..' && !value.startsWith(`..${path.sep}`) && !path.isAbsolute(value));
}
function relative(file, base = root) { return path.relative(base, file).split(path.sep).join('/') || '.'; }
function physicalDestination(file) {
    const suffix = [];
    let current = path.resolve(file);
    while (!fs.existsSync(current)) { suffix.unshift(path.basename(current)); current = path.dirname(current); }
    return path.join(fs.realpathSync(current), ...suffix);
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
function jsonFile(file) {
    const value = JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
    if (!value || typeof value !== 'object' || Array.isArray(value)) fail(`Expected a JSON object: ${file}`);
    return value;
}
function matches(value, pattern) { return match(value, pattern, { dot: true, nonegate: true }); }
function excluded(file) {
    const value = relative(file);
    return opt.exclude.some(pattern => matches(value, pattern) || matches(value, `${pattern}/**`));
}
function parseArguments(argv) {
    const values = new Map([['--root', 'root'], ['--knip-bin', 'knipBin'], ['--knip-version', 'knipVersion'],
        ['--config', 'config'], ['--timeout', 'timeout'], ['--report-dir', 'reportDir']]);
    const flags = new Map([['--json', 'json'], ['--download', 'download'], ['--list-projects', 'list'],
        ['--include-generated', 'generated'], ['--fail-on-findings', 'failOnFindings']]);
    const arrays = new Map([['--workspace', 'workspace'], ['--exclude', 'exclude'], ['--ignore-package', 'ignore']]);
    for (let index = 0; index < argv.length; index++) {
        const arg = argv[index];
        if (arg === '--help' || arg === '-h') { process.stdout.write(HELP); return false; }
        if (flags.has(arg)) opt[flags.get(arg)] = true;
        else if (values.has(arg) || arrays.has(arg)) {
            const value = argv[++index];
            if (!value || value.startsWith('--')) fail(`${arg} requires a value`);
            if (arrays.has(arg)) opt[arrays.get(arg)].push(value.replace(/^\.\//, '').replace(/\/$/, ''));
            else opt[values.get(arg)] = value;
        } else if (!arg.startsWith('-') && !opt.root) opt.root = arg;
        else fail(`Unknown argument: ${arg}; see --help`);
    }
    opt.timeout = Number(opt.timeout);
    if (!Number.isSafeInteger(opt.timeout) || opt.timeout < 1 || opt.timeout > 86400) fail('--timeout must be an integer from 1 to 86400');
    if (opt.exclude.some(pattern => path.isAbsolute(pattern) || pattern.startsWith('!') || pattern.split('/').includes('..')))
        fail('--exclude requires a positive, root-relative glob without parent traversal');
    for (const key of ['root', 'config', 'knipBin', 'reportDir']) if (opt[key]) opt[key] = path.resolve(opt[key]);
    return true;
}
function tooling() {
    const npm = which('npm');
    if (!npm) fail('A standard npm installation is required for bundled semver/glob utilities');
    const paths = [path.dirname(fs.realpathSync(npm)),
        path.join(path.dirname(fs.realpathSync(npm)), 'node_modules', 'npm'),
        path.join(path.dirname(process.execPath), 'node_modules', 'npm'),
        path.resolve(path.dirname(process.execPath), '../lib/node_modules/npm'), '/usr/share/nodejs/npm'];
    function bundled(name) {
        try { return require(require.resolve(name, { paths })); }
        catch { fail(`Cannot locate npm's bundled ${name}; use a standard Node/npm installation`); }
    }
    semver = bundled('semver'); npa = bundled('npm-package-arg');
    const minimatch = bundled('minimatch'); match = minimatch.minimatch || minimatch;
    // Reuse npm's Windows shim resolution and argument escaping; no shell:true
    // interpolation of repository paths or package names.
    if (windows) platformSpawn = bundled('cross-spawn');
    if (semver.lt(process.versions.node, '18.18.0')) fail('Node.js >=18.18 is required');
    if (!semver.valid(opt.knipVersion) || ![5, 6].includes(semver.major(opt.knipVersion)))
        fail('--knip-version must be an exact Knip 5 or 6 version');
}
function stopChild(signal = 'SIGTERM') {
    const child = activeChild;
    if (!child?.pid || child.exitCode !== null || child.signalCode !== null) return;
    if (windows) {
        const taskkill = path.join(process.env.SystemRoot || 'C:\Windows', 'System32', 'taskkill.exe');
        const killer = spawn(taskkill, ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
        killer.on('error', () => { try { child.kill(); } catch { /* stopped */ } });
        return;
    }
    try { process.kill(-child.pid, signal); } catch { try { child.kill(signal); } catch { /* stopped */ } }
}
function requestCancellation(code) {
    if (interrupted) return;
    interrupted = code; stopChild();
    const timer = setTimeout(() => stopChild('SIGKILL'), 2000); timer.unref();
}
for (const [signal, code] of [['SIGINT', 130], ['SIGTERM', 143]]) process.on(signal, () => requestCancellation(code));
const control = createInterface({ input: process.stdin, crlfDelay: Infinity });
control.on('line', line => { if (line === 'cancel') requestCancellation(130); });
control.on('close', () => { if (!completing) requestCancellation(143); });
for (const stream of [process.stdout, process.stderr]) stream.on('error', error => {
    if (error.code !== 'EPIPE') requestCancellation(143);
});

async function run(command, args, cwd, label, env = {}) {
    if (interrupted) fail('Interrupted');
    const number = String(++commandNumber).padStart(4, '0');
    if (reportDir) log(`[${relative(cwd)}] ${label}`);
    const result = await new Promise(resolve => {
        let stdout = '', stderr = '', problem = null, killTimer;
        const child = platformSpawn(command, args, { cwd, detached: !windows, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
            env: { ...process.env, NO_COLOR: '1', FORCE_COLOR: '0', COREPACK_ENABLE_AUTO_PIN: '0',
                COREPACK_ENABLE_DOWNLOAD_PROMPT: '0', npm_config_ignore_scripts: 'true', ...env } });
        activeChild = child;
        const terminate = reason => {
            if (problem) return;
            problem = reason; stopChild(); killTimer = setTimeout(() => stopChild('SIGKILL'), 2000);
        };
        for (const [stream, name] of [[child.stdout, 'stdout'], [child.stderr, 'stderr']]) {
            stream.setEncoding('utf8');
            stream.on('data', chunk => {
                if (name === 'stdout') stdout += chunk; else stderr += chunk;
                if (stdout.length + stderr.length > 64 * 1024 * 1024) terminate('Command output exceeded 64 MiB');
            });
        }
        const timer = setTimeout(() => terminate(`Timed out after ${opt.timeout}s`), opt.timeout * 1000);
        const heartbeat = setInterval(() => log(`[${relative(cwd)}] Still running: ${label}`), 30000);
        child.on('error', error => { problem = error.message; });
        child.on('close', (code, signal) => {
            clearTimeout(timer); clearTimeout(killTimer); clearInterval(heartbeat); activeChild = null;
            resolve({ stdout, stderr, code, signal, problem });
        });
    });
    if (reportDir) {
        const file = path.join(reportDir, 'logs', `${number}.log`);
        fs.writeFileSync(file, clean(`${JSON.stringify({ command, args, cwd, label, code: result.code, signal: result.signal })}\n\nSTDOUT\n${result.stdout}\nSTDERR\n${result.stderr}`), { mode: 0o600 });
        report.commands.push({ label, directory: relative(cwd), code: result.code, log: relative(file, reportDir) });
    }
    if (interrupted) fail('Interrupted');
    if (result.problem) fail(`${label}: ${result.problem}`);
    return result;
}
function checked(result, label) {
    if (result.code !== 0) fail(`${label} failed (exit ${result.code ?? result.signal}): ${clean(result.stderr || result.stdout).slice(-1500)}`);
    return result.stdout;
}

function discover() {
    function walk(directory) {
        if (directory !== root && fs.existsSync(path.join(directory, '.git'))) {
            report.warnings.push(`Nested Git checkout skipped: ${relative(directory)}. Analyze separately.`); return;
        }
        for (const entry of fs.readdirSync(directory, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
            const file = path.join(directory, entry.name);
            if (excluded(file)) continue;
            if (entry.isDirectory()) {
                if (!hardIgnored.has(entry.name) && (opt.generated || !generatedDirs.has(entry.name))) walk(file);
            } else if (entry.isSymbolicLink()) {
                if (entry.name === 'package.json') report.errors.push(`Symlinked manifest was not analyzed: ${relative(file)}`);
            } else if (entry.isFile()) {
                files.push(file);
                if (entry.name === 'package.json') {
                    try {
                        const data = jsonFile(file);
                        for (const section of dependencySections) {
                            if (data[section] && (typeof data[section] !== 'object' || Array.isArray(data[section]))) fail(`Invalid ${section}`);
                            for (const [name, spec] of Object.entries(data[section] || {})) {
                                if (typeof spec !== 'string') fail(`Invalid requirement for ${name}`);
                                npa.resolve(name, '*', directory);
                            }
                        }
                        manifests.push({ file, directory, data });
                        if (data.name) allWorkspaceNames.add(data.name);
                    } catch (error) { report.errors.push(`${relative(file)}: ${clean(error.message)}`); }
                } else if (entry.name === 'package.json5' || entry.name === 'package.yaml') {
                    report.errors.push(`Unsupported manifest: ${relative(file)}; Knip analysis requires package.json`);
                }
            }
        }
    }
    walk(root);
    const units = [];
    for (const manifest of manifests.sort((a, b) => a.directory.split(path.sep).length - b.directory.split(path.sep).length || a.file.localeCompare(b.file))) {
        let unit = units.find(value => inside(value.directory, manifest.directory));
        if (!unit) {
            unit = { directory: manifest.directory, name: relative(manifest.directory), members: [],
                errors: [], warnings: [], diagnostics: [], findings: [], state: 'pending' };
            units.push(unit);
        }
        unit.members.push(manifest);
    }
    if (!units.length) fail('No package.json manifests found under --root');
    return units;
}
function selectedManifest(manifest) {
    return !opt.workspace.length || opt.workspace.some(pattern => matches(relative(manifest.directory), pattern) ||
        matches(manifest.data.name || '', pattern) || matches(relative(manifest.file), pattern));
}
function pnpFile(directory) {
    for (const name of ['.pnp.cjs', '.pnp.js']) if (fs.existsSync(path.join(directory, name))) return path.join(directory, name);
    return null;
}
function commandFor(file) {
    if (!fs.existsSync(file) || !fs.statSync(file).isFile()) fail(`Knip executable not found: ${file}`);
    const resolved = fs.realpathSync(file);
    return /\.[cm]?js$/i.test(resolved) ? { command: process.execPath, args: [resolved], entry: resolved } :
        { command: resolved, args: [], entry: resolved };
}
async function analyzerFor(unit) {
    let analyzer = opt.knipBin ? commandFor(opt.knipBin) : null;
    const pnp = pnpFile(unit.directory);
    if (!analyzer) {
        let directory = unit.directory;
        while (true) {
            const file = path.join(directory, 'node_modules', 'knip', 'package.json');
            if (fs.existsSync(file)) {
                const pkg = jsonFile(file);
                const bin = typeof pkg.bin === 'string' ? pkg.bin : pkg.bin?.knip;
                if (pkg.name !== 'knip' || !bin) fail(`Invalid local Knip installation: ${file}`);
                analyzer = commandFor(path.resolve(path.dirname(file), bin)); break;
            }
            const parent = path.dirname(directory);
            if (parent === directory) break;
            directory = parent;
        }
    }
    if (pnp && !analyzer) {
        if (!which('yarn')) fail(`${unit.name}: Yarn PnP requires the project's Yarn runtime`);
        const result = await run('yarn', ['bin', 'knip'], unit.directory, 'Locate Yarn PnP Knip binary');
        if (result.code === 0 && result.stdout.trim()) analyzer = { command: 'yarn', args: ['node', result.stdout.trim()], entry: result.stdout.trim() };
        else fail(`${unit.name}: install Knip in this Yarn PnP project, then rerun; external downloads cannot replace a PnP-managed tool`);
    }
    if (!analyzer && downloaded) analyzer = { ...downloaded };
    if (!analyzer && opt.download) {
        toolDirectory = fs.mkdtempSync(path.join(reportDir, 'temporary-knip-'));
        fs.writeFileSync(path.join(toolDirectory, 'package.json'), JSON.stringify({ name: 'unused-packages-analyzer', private: true }), { mode: 0o600 });
        const result = await run('npm', ['install', '--prefix', toolDirectory, '--ignore-scripts', '--no-audit', '--no-fund',
            '--save-exact', '--package-lock=false', `knip@${opt.knipVersion}`], toolDirectory,
            `Download isolated Knip ${opt.knipVersion}`, { npm_config_cache: path.join(toolDirectory, 'npm-cache'), npm_config_engine_strict: 'true' });
        checked(result, 'Temporary Knip installation');
        downloaded = commandFor(path.join(toolDirectory, 'node_modules', 'knip', 'bin', 'knip.js'));
        analyzer = { ...downloaded };
    }
    if (!analyzer) fail(`${unit.name}: Knip is not installed. Use --download for an isolated temporary copy, --knip-bin FILE, or install Knip in the project.`);
    if (pnp && analyzer.command !== 'yarn') {
        if (!which('yarn')) fail(`${unit.name}: Yarn is required to load the PnP dependency graph`);
        if (analyzer.command !== process.execPath) fail('For PnP, --knip-bin must point to the Knip JavaScript entry point');
        analyzer = { command: 'yarn', args: ['node', analyzer.entry], entry: analyzer.entry };
    }
    const version = checked(await run(analyzer.command, [...analyzer.args, '--version'], unit.directory, 'Check Knip version'), 'Knip --version').trim().replace(/^knip\s+v?/, '');
    if (!semver.valid(version) || ![5, 6].includes(semver.major(version))) fail(`Unsupported Knip version: ${version}; use Knip 5 or 6`);
    return { ...analyzer, version };
}

function configuration(unit, index) {
    const rootManifest = unit.members[0];
    const existing = opt.config || configNames.map(name => path.join(unit.directory, name)).find(file => fs.existsSync(file));
    if (existing || Object.hasOwn(rootManifest.data, 'knip')) {
        if (opt.exclude.length) fail('Path exclusions require generated configuration. Use the existing Knip config to control its source scope instead.');
        unit.configMode = 'existing'; unit.config = existing || `${rootManifest.file}#knip`;
        return existing ? ['--config', existing] : [];
    }
    const ignore = [...hardIgnored, ...(opt.generated ? [] : generatedDirs)].map(name => `**/${name}/**`);
    ignore.push(...opt.exclude.map(pattern => relative(path.resolve(root, pattern), unit.directory)));
    const workspaces = Object.create(null);
    for (const member of unit.members) {
        const patterns = { entry: [sourcePattern], project: [sourcePattern] };
        if (fs.existsSync(path.join(unit.directory, 'nx.json')) ||
            [...dependencySections].some(section => Object.keys(member.data[section] || {}).some(name => name === 'nx' || /^@(?:nx|nrwl)\//.test(name)))) {
            // Nx's native defaults only cover conventional apps/libs paths.
            patterns.nx = { config: ['nx.json', '**/project.json', 'package.json'] };
        }
        const key = relative(member.directory, unit.directory).replace(/([\\*?[\]{}()!+@])/g, '\\$1');
        workspaces[key] = patterns;
    }
    const ignoreWorkspaces = [...hardIgnored, ...(opt.generated ? [] : generatedDirs)].flatMap(name => [`**/${name}`, `**/${name}/**`]);
    ignoreWorkspaces.push(...opt.exclude.map(pattern => relative(path.resolve(root, pattern), unit.directory)));
    const config = { workspaces, ignore, ignoreWorkspaces };
    const file = path.join(reportDir, 'configs', `${String(index + 1).padStart(3, '0')}.knip.json`);
    fs.writeFileSync(file, JSON.stringify(config, null, 2), { mode: 0o600 });
    unit.configMode = 'generated-all-source'; unit.config = file;
    return ['--config', file];
}
function installedMetadata(unit) {
    unit.missingInstalledMetadata = [];
    if (pnpFile(unit.directory)) return true;
    for (const member of unit.members) {
        for (const section of ['dependencies', 'devDependencies']) for (const name of Object.keys(member.data[section] || {})) {
            if (allWorkspaceNames.has(name)) continue;
            let directory = member.directory, found = false;
            while (true) {
                if (fs.existsSync(path.join(directory, 'node_modules', name, 'package.json'))) { found = true; break; }
                const parent = path.dirname(directory);
                if (parent === directory) break;
                directory = parent;
            }
            if (!found) unit.missingInstalledMetadata.push({ manifest: relative(member.file), name });
        }
    }
    return unit.missingInstalledMetadata.length === 0;
}
function quotedReference(name, file) {
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const pattern = new RegExp(`(?:^|["'\\s:=~])${escaped}(?=[/"'\\s:@]|$)`, 'm');
    if (!supplementaryText.has(file)) supplementaryText.set(file, fs.readFileSync(file, 'utf8'));
    const text = supplementaryText.get(file);
    if (text.includes('\0')) return null;
    const result = pattern.exec(text);
    return result ? { file: relative(file), line: text.slice(0, result.index).split('\n').length } : null;
}
function supplementaryReferences(unit, declaration) {
    const evidence = [];
    const names = new Set([declaration.name, declaration.package]);
    const manifest = unit.members.find(member => relative(member.file) === declaration.manifest);
    let directory = manifest.directory;
    while (true) {
        const metadata = path.join(directory, 'node_modules', declaration.name, 'package.json');
        if (fs.existsSync(metadata)) {
            const pkg = jsonFile(metadata);
            if (typeof pkg.bin === 'string') names.add((pkg.name || declaration.package).split('/').pop());
            else if (pkg.bin && typeof pkg.bin === 'object') for (const binary of Object.keys(pkg.bin)) names.add(binary);
            break;
        }
        const parent = path.dirname(directory);
        if (parent === directory) break;
        directory = parent;
    }
    for (const file of files) {
        const basename = path.basename(file);
        if (!inside(unit.directory, file) || basename === 'package.json' || excludedFiles.test(basename) ||
            configNames.includes(basename) || basename === 'pnpm-workspace.yaml' || !supplementaryExtensions.test(file)) continue;
        if (fs.statSync(file).size > 2 * 1024 * 1024) continue;
        for (const name of names) {
            const value = quotedReference(name, file);
            if (value) { evidence.push({ ...value, reference: name }); break; }
        }
        if (evidence.length === 5) break;
    }
    return evidence;
}
function declarations(manifest, name) {
    const result = [];
    for (const section of dependencySections) {
        for (const [declaredName, requirement] of Object.entries(manifest.data[section] || {})) {
            let actual = declaredName;
            try { const parsed = npa.resolve(declaredName, requirement, manifest.directory); if (parsed.type === 'alias') actual = parsed.subSpec.name; } catch { /* non-registry protocol */ }
            if (declaredName === name || actual === name) result.push({ section, name: declaredName, package: actual, requirement });
        }
    }
    return result;
}
function readFindings(unit, data) {
    if (!data || typeof data !== 'object' || Array.isArray(data) || !Array.isArray(data.issues)) fail('Unsupported/empty Knip JSON schema; no clean result can be inferred');
    const members = new Map(unit.members.map(member => [member.file, member]));
    const seen = new Set();
    let issueCount = 0;
    for (const row of data.issues) {
        if (!row || typeof row.file !== 'string') fail('Knip report contains a malformed issue row');
        const file = path.resolve(unit.directory, row.file);
        if (!inside(root, file)) fail(`Knip reported a path outside the selected root: ${row.file}`);
        for (const type of ['dependencies', 'devDependencies', 'optionalPeerDependencies']) {
            if (row[type] !== undefined && !Array.isArray(row[type])) fail(`Invalid Knip ${type} issue list`);
            for (const raw of row[type] || []) {
                issueCount++;
                const name = typeof raw === 'string' ? raw : raw?.name;
                if (typeof name !== 'string') fail('Knip dependency issue is missing a name');
                const manifest = members.get(file);
                if (!manifest) {
                    if (!excluded(file)) unit.errors.push(`Unmapped dependency declaration: ${relative(file)} (${name})`);
                    continue;
                }
                const declared = declarations(manifest, name);
                const exact = declared.filter(item => item.name === name);
                let matching = exact.length ? exact : declared;
                const preferredSections = type === 'devDependencies' ? ['devDependencies'] :
                    type === 'optionalPeerDependencies' ? ['peerDependencies'] : ['dependencies', 'optionalDependencies'];
                const preferred = matching.filter(item => preferredSections.includes(item.section));
                // Some reporter versions merge dependency categories. Prefer the
                // precise category whenever present, especially consumer peers.
                if (preferred.length) matching = preferred;
                else if (type !== 'dependencies') matching = [];
                if (!matching.length) { unit.errors.push(`Dependency ${name} is absent from the reported declaration category in ${relative(file)}`); continue; }
                const ambiguousAlias = new Set(matching.map(item => item.name)).size > 1;
                for (const declaration of matching) {
                    const identity = `${file}\0${declaration.section}\0${declaration.name}`;
                    if (seen.has(identity)) continue; seen.add(identity);
                    const finding = { ...declaration, manifest: relative(file), workspace: relative(manifest.directory),
                        workspaceName: manifest.data.name || null, analyzerIssue: type, status: 'candidate',
                        reasons: ['Knip found no usage in the analyzed source, scripts, or supported tooling configuration.'], evidence: [] };
                    const review = reason => { finding.status = 'review'; finding.reasons.push(reason); };
                    if (ambiguousAlias) review('Several aliases map to the reported package; verify which declaration is unused.');
                    if (declaration.name.startsWith('@types/')) review('Ambient TypeScript types may be loaded implicitly.');
                    if (declaration.section === 'peerDependencies') review('Peer requirements describe a consumer contract.');
                    if (declaration.section === 'optionalDependencies') review('Optional/platform-specific installation may be intentional.');
                    if (allWorkspaceNames.has(declaration.package)) review('Internal workspace edge; check task graphs, consumers, and published entry points.');
                    if (!unit.installedMetadata) review('Installed dependency metadata was not found; install the repository dependencies before confirming removal.');
                    finding.evidence = supplementaryReferences(unit, finding);
                    if (finding.evidence.length) review('A possible reference exists in configuration, styles, or scripts; inspect the listed evidence.');
                    if (opt.ignore.some(pattern => matchesPackage(declaration, pattern))) {
                        finding.status = 'ignored'; finding.reasons.push('Suppressed by --ignore-package.');
                    }
                    finding.selected = selectedManifest(manifest);
                    unit.findings.push(finding);
                }
            }
        }
        for (const type of ['unlisted', 'binaries', 'unresolved', 'catalog', 'catalogReferences']) {
            if (row[type] !== undefined && !Array.isArray(row[type])) fail(`Invalid Knip ${type} issue list`);
            for (const value of row[type] || []) {
                issueCount++;
                unit.diagnostics.push({ type, file: relative(file), name: typeof value === 'string' ? value : value?.name,
                    affectsCoverage: ['unlisted', 'binaries', 'unresolved'].includes(type) });
            }
        }
    }
    const coverageIssues = unit.diagnostics.filter(item => item.affectsCoverage);
    if (coverageIssues.length || unit.errors.length) {
        for (const finding of unit.findings) if (finding.status === 'candidate') {
            finding.status = 'review'; finding.reasons.push('The analysis also has unresolved/missing dependency or command information.');
        }
    }
    if (data.suppressed !== undefined && !Array.isArray(data.suppressed)) fail('Invalid Knip suppressions schema');
    unit.analyzerSuppressed = data.suppressed || [];
    return issueCount;
}
function matchesPackage(declaration, pattern) { return matches(declaration.name, pattern) || matches(declaration.package, pattern); }

async function analyze(unit, index) {
    try {
        if (!unit.members.some(member => dependencySections.some(section => Object.keys(member.data[section] || {}).length))) {
            unit.state = 'no-dependencies'; return;
        }
        const analyzer = await analyzerFor(unit);
        unit.analyzer = analyzer; unit.installedMetadata = installedMetadata(unit);
        const args = [...analyzer.args, '--directory', unit.directory, '--dependencies', '--reporter', 'json', '--no-progress',
            '--cache-location', path.join(reportDir, 'cache', String(index + 1)), ...configuration(unit, index)];
        const result = await run(analyzer.command, args, unit.directory, `Analyze dependencies with Knip ${analyzer.version}`);
        if (![0, 1].includes(result.code)) fail(`Knip analysis failed (exit ${result.code ?? result.signal}): ${clean(result.stderr || result.stdout).slice(-2000)}`);
        let data;
        try { data = JSON.parse(result.stdout.trim()); } catch { fail(`Knip did not return valid JSON: ${clean(result.stderr || result.stdout).slice(-1200)}`); }
        fs.writeFileSync(path.join(reportDir, 'raw', `${String(index + 1).padStart(3, '0')}.json`), clean(JSON.stringify(data, null, 2)), { mode: 0o600 });
        const count = readFindings(unit, data);
        if (result.code === 1 && !count) fail('Knip exited 1 without valid reported issues; analysis is incomplete');
        unit.state = unit.errors.length || !unit.installedMetadata || unit.diagnostics.some(item => item.affectsCoverage) ? 'incomplete' : 'complete';
    } catch (error) {
        unit.state = 'error'; unit.errors.push(clean(error.message));
        for (const finding of unit.findings) if (finding.status === 'candidate') {
            finding.status = 'review'; finding.reasons.push('This analysis root did not finish successfully.');
        }
        log(`[${unit.name}] ${error.message}`);
        if (interrupted) throw error;
    }
}
function summary() {
    const findings = report.projects.flatMap(unit => unit.findings).filter(item => item.selected);
    report.findings = findings;
    report.summary = { analysisRoots: report.projects.length,
        manifests: report.projects.reduce((sum, unit) => sum + unit.members.length, 0),
        candidates: findings.filter(item => item.status === 'candidate').length,
        review: findings.filter(item => item.status === 'review').length,
        ignored: findings.filter(item => item.status === 'ignored').length,
        incompleteRoots: report.projects.filter(unit => ['error', 'incomplete', 'pending'].includes(unit.state)).length,
        analyzerSuppressions: report.projects.reduce((sum, unit) => sum + (unit.analyzerSuppressed || []).length, 0) };
}
function textReport() {
    const lines = [`Unused dependency report: ${root}`, 'Removal candidates require review and a passing build/test run.', ''];
    const rows = report.findings.filter(item => item.status !== 'ignored').sort((a, b) =>
        a.status.localeCompare(b.status) || a.manifest.localeCompare(b.manifest) || a.name.localeCompare(b.name));
    if (!rows.length) lines.push(report.summary.incompleteRoots || report.errors.length ?
        'No candidates could be confirmed; analysis is incomplete.' : 'No unused dependency candidates in the analyzed scope.');
    else for (const item of rows) {
        lines.push(`[${item.status.toUpperCase()}] ${item.name} (${item.section}: ${item.requirement})`,
            `  ${item.manifest}`, `  ${item.reasons.slice(1).join(' ') || item.reasons[0]}`);
        for (const evidence of item.evidence) lines.push(`  Reference: ${evidence.file}:${evidence.line}`);
    }
    lines.push('', `Roots: ${report.summary.analysisRoots}; manifests: ${report.summary.manifests}; candidates: ${report.summary.candidates}; review: ${report.summary.review}; ignored: ${report.summary.ignored}; incomplete roots: ${report.summary.incompleteRoots}.`);
    for (const unit of report.projects) {
        for (const error of unit.errors) lines.push(`Error (${unit.name}): ${error}`);
        const coverage = unit.diagnostics.filter(item => item.affectsCoverage);
        if (coverage.length) lines.push(`Review (${unit.name}): ${coverage.length} missing/unresolved dependency or binary issue(s); see report.json.`);
    }
    for (const error of report.errors) lines.push(`Error: ${error}`);
    for (const warning of report.warnings) lines.push(`Note: ${warning}`);
    if (report.summary.analyzerSuppressions) lines.push(`Knip suppression groups: ${report.summary.analyzerSuppressions}.`);
    lines.push(`Reports and analyzer logs: ${reportDir}`);
    return `${clean(lines.join('\n'))}\n`;
}
async function main() {
    if (!parseArguments(invocation)) return 0;
    tooling();
    root = fs.realpathSync(opt.root || process.cwd());
    if (!fs.statSync(root).isDirectory()) fail('--root must be a directory');
    if (!opt.root && which('git')) {
        const result = await run('git', ['rev-parse', '--show-toplevel'], root, 'Find Git root');
        if (result.code === 0) root = fs.realpathSync(result.stdout.trim());
    }
    if (opt.reportDir) {
        const destination = physicalDestination(opt.reportDir);
        if (inside(root, destination) || inside(destination, root)) fail('--report-dir must be outside the analyzed checkout');
        reportDir = opt.reportDir;
    } else {
        const temporary = fs.realpathSync(os.tmpdir());
        if (inside(root, temporary)) fail('The system temporary directory is inside --root; provide an external --report-dir');
        reportDir = fs.mkdtempSync(path.join(temporary, 'unused-packages-report-'));
    }
    if (fs.existsSync(reportDir)) {
        if (fs.lstatSync(reportDir).isSymbolicLink() || !fs.statSync(reportDir).isDirectory() || fs.readdirSync(reportDir).length)
            fail('--report-dir must be a new or empty directory, not a symlink');
    } else fs.mkdirSync(reportDir, { recursive: true, mode: 0o700 });
    reportDir = fs.realpathSync(reportDir);
    if (inside(root, reportDir) || inside(reportDir, root)) fail('--report-dir must be outside the analyzed checkout');
    for (const name of ['logs', 'configs', 'raw']) fs.mkdirSync(path.join(reportDir, name), { mode: 0o700 });
    report = { schemaVersion: 1, startedAt: new Date().toISOString(), root, mode: 'report-only',
        projects: [], findings: [], errors: [], warnings: [], commands: [],
        scope: { exclude: opt.exclude, workspace: opt.workspace, ignorePackages: opt.ignore, includeGenerated: opt.generated },
        limitations: ['Static analysis cannot prove absence of dynamic or convention-based runtime loading.',
            'Peer, optional, internal, and ambient-type requirements need contextual review.',
            'Existing Knip configuration and suppressions determine its analysis scope.'] };
    report.projects = discover();
    if (opt.config && report.projects.length !== 1) fail('--config requires a single analysis root; narrow --root or use per-project Knip configuration');
    if (opt.workspace.length && !manifests.some(selectedManifest)) fail('--workspace matched no discovered manifest names or paths');
    for (const unit of report.projects) {
        log(`Analysis root: ${unit.name}; manifests: ${unit.members.length}`);
        if (opt.list) for (const member of unit.members) log(`  ${relative(member.file)}${member.data.name ? ` (${member.data.name})` : ''}`);
    }
    if (opt.list) { report.discoveryOnly = true; for (const unit of report.projects) unit.state = 'discovered'; return report.errors.length ? 2 : 0; }
    for (let index = 0; index < report.projects.length; index++) await analyze(report.projects[index], index);
    summary();
    if (report.errors.length || report.summary.incompleteRoots) return 2;
    return opt.failOnFindings && report.summary.candidates ? 1 : 0;
}

(async () => {
    let code = 2;
    try { code = await main(); }
    catch (error) { log(`Error: ${error.message}`); if (report) report.errors.push(clean(error.message)); }
    finally {
        completing = true; control.close(); process.stdin.destroy();
        if (toolDirectory) {
            try { fs.rmSync(toolDirectory, { recursive: true, force: true }); }
            catch (error) { if (report) report.warnings.push(`Could not remove temporary analyzer directory: ${toolDirectory}: ${error.message}`); }
        }
        if (interrupted) code = interrupted;
        if (report) {
            summary(); report.finishedAt = new Date().toISOString(); report.exitCode = code;
            report.projects = report.projects.map(unit => ({ ...unit,
                members: unit.members.map(member => ({ manifest: relative(member.file), name: member.data.name || null })) }));
            try {
                const json = `${clean(JSON.stringify(report, null, 2))}\n`;
                const text = textReport();
                fs.writeFileSync(path.join(reportDir, 'report.json'), json, { mode: 0o600 });
                fs.writeFileSync(path.join(reportDir, 'report.txt'), text, { mode: 0o600 });
                const tsv = [['status', 'manifest', 'dependency', 'section', 'requirement', 'reason'], ...report.findings.map(item =>
                    [item.status, item.manifest, item.name, item.section, item.requirement, item.reasons.join(' ')])]
                    .map(row => row.map(value => clean(value).replace(/[\t\r\n]/g, ' ')).join('\t')).join('\n');
                fs.writeFileSync(path.join(reportDir, 'report.tsv'), `${tsv}\n`, { mode: 0o600 });
                if (opt.json) process.stdout.write(json);
                else if (!report.discoveryOnly) process.stdout.write(text);
                log(`Report: ${path.join(reportDir, 'report.json')}`);
            } catch (error) { log(`Could not write report: ${error.message}`); code = 2; }
        }
        process.exitCode = code;
    }
})();
'@

$TaskProcess = $null
$TaskStarted = $false
$TaskExitCode = 2

try {
    $TaskNodeCommand = Get-Command node -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $TaskNodeCommand) { throw 'Node.js >=18.18 is required.' }
    $TaskLocation = Get-Location
    if ($TaskLocation.Provider.Name -ne 'FileSystem') { throw 'Run from a filesystem directory first.' }

    $TaskArguments = [System.Collections.Generic.List[string]]::new()
    foreach ($TaskValueOption in @(
        @('--root', $Root), @('--knip-bin', $KnipBin), @('--knip-version', $KnipVersion),
        @('--config', $ConfigFile), @('--timeout', [string] $TimeoutSeconds), @('--report-dir', $ReportDirectory)
    )) {
        if (-not [string]::IsNullOrEmpty($TaskValueOption[1])) {
            $TaskArguments.Add($TaskValueOption[0]); $TaskArguments.Add($TaskValueOption[1])
        }
    }
    foreach ($TaskFlag in @(
        @('--include-generated', $IncludeGenerated), @('--list-projects', $ListProjects),
        @('--download', $Download), @('--json', $Json), @('--fail-on-findings', $FailOnFindings)
    )) {
        if ($TaskFlag[1]) { $TaskArguments.Add($TaskFlag[0]) }
    }
    foreach ($TaskPattern in $Workspace) { $TaskArguments.Add('--workspace'); $TaskArguments.Add($TaskPattern) }
    foreach ($TaskPattern in $Exclude) { $TaskArguments.Add('--exclude'); $TaskArguments.Add($TaskPattern) }
    foreach ($TaskPattern in $IgnorePackage) { $TaskArguments.Add('--ignore-package'); $TaskArguments.Add($TaskPattern) }
    $TaskPayload = @{ engine = $TaskEngineSource; args = $TaskArguments.ToArray() } | ConvertTo-Json -Depth 5 -Compress

    # Only this short, fixed bootstrap is a command-line argument. Engine source
    # and invocation data travel over stdin, avoiding Windows length/quoting limits.
    # compileFunction evaluates trusted literal source with arguments kept separate.
    $TaskBootstrap = @'
const vm = require('node:vm');
let input = '', launched = false;
process.stdin.setEncoding('utf8');
function receive(chunk) {
    input += chunk;
    const newline = input.indexOf('\n');
    if (newline < 0) return;
    process.stdin.removeListener('data', receive);
    process.stdin.pause();
    try {
        const data = JSON.parse(input.slice(0, newline));
        if (typeof data.engine !== 'string' || !Array.isArray(data.args) || data.args.some(value => typeof value !== 'string'))
            throw new Error('Invalid PowerShell launcher input');
        globalThis.__ghasUnusedArguments = data.args;
        launched = true;
        vm.compileFunction(data.engine, ['require'], { filename: 'list_unused_packages.ps1:embedded' })(require);
        const remaining = input.slice(newline + 1);
        input = '';
        if (remaining) process.stdin.emit('data', remaining);
        process.stdin.resume();
    } catch (error) {
        console.error(`Error: ${error.message}`); process.exitCode = 2; process.stdin.destroy();
    }
}
process.stdin.on('data', receive);
process.stdin.on('end', () => {
    if (!launched) { console.error('Error: PowerShell launcher closed before initialization'); process.exitCode = 2; }
});
'@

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
    $TaskStartInfo.ArgumentList.Add('-e')
    $TaskStartInfo.ArgumentList.Add($TaskBootstrap)
    $TaskProcess = [System.Diagnostics.Process]::new()
    $TaskProcess.StartInfo = $TaskStartInfo
    if (-not $TaskProcess.Start()) { throw 'Could not start the dependency analysis engine.' }
    $TaskStarted = $true
    $TaskOutputRead = $TaskProcess.StandardOutput.ReadLineAsync()
    $TaskErrorRead = $TaskProcess.StandardError.ReadLineAsync()
    $TaskProcess.StandardInput.WriteLine($TaskPayload)
    $TaskProcess.StandardInput.Flush()

    # Keep stdin open for cancellation. Read both output streams live so the
    # scanner can report progress without pipe-buffer deadlocks or JSON pollution.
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
            try {
                $TaskProcess.StandardInput.WriteLine('cancel')
                $TaskProcess.StandardInput.Flush()
                if (-not $TaskProcess.WaitForExit(15000)) {
                    $TaskProcess.Kill($true)
                    [void] $TaskProcess.WaitForExit(5000)
                    [Console]::Error.WriteLine('Engine required forced termination; inspect the partial report and temporary-tool directory.')
                }
            }
            catch { try { $TaskProcess.Kill($true) } catch { <# Already stopped. #> } }
        }
        $TaskProcess.Dispose()
    }
}
exit $TaskExitCode
