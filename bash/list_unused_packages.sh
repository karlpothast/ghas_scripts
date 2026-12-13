#!/usr/bin/env bash
# Report-only dependency analysis; no package removal or lockfile edits.
set -euo pipefail
command -v node >/dev/null 2>&1 || {
    printf 'Error: Node.js >=18.18 is required.\n' >&2
    exit 2
}
exec node - "$@" <<'UNUSED_NODE'
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');

const HELP = `Usage: list_unused_packages.sh [DIRECTORY] [options]

List unused package.json dependency declarations across a monorepo or ordinary
JavaScript/TypeScript repository. Uses Knip's source, script, configuration, and
workspace analysis. This script never removes packages or enables Knip --fix.

Scope:
  --root DIR             Scan DIR (default: Git top level, otherwise current dir)
  --workspace GLOB       Filter reported workspace names/paths; repeatable.
                         All discovered workspaces are analyzed for shared usage.
  --exclude GLOB         Exclude root-relative paths from discovery/generated config
  --ignore-package GLOB  Suppress matching dependency names in the report; repeatable
  --include-generated    Also include dist, build, coverage, out, .next, .nuxt,
                         .output, and target directories
  --list-projects        List analysis roots and manifests without requiring Knip

Analyzer:
  --knip-bin FILE        Explicit Knip JavaScript entry point or executable
  --download            If no local Knip is available, install a pinned copy in
                         a temporary tool directory outside the checkout
  --knip-version VERSION Exact version for --download (default: 5.73.4)
  --config FILE          Use this Knip config (requires a single analysis root)
  --timeout SECONDS      Timeout per external command (default: 300)

Output:
  --json                Print the complete JSON report to stdout
  --report-dir DIR       New/empty directory outside the checkout for JSON, TSV,
                         configs, and analyzer logs (default: private temp dir)
  --fail-on-findings     Exit 1 if removal candidates are found
  -h, --help            Show this help

Examples:
  list_unused_packages.sh /work/repo --list-projects
  list_unused_packages.sh --root /work/repo
  list_unused_packages.sh --root /work/repo --download
  list_unused_packages.sh --root /work/repo --workspace '@acme/*' --json
  list_unused_packages.sh --root /work/repo --ignore-package '@types/*'

Requires Node >=18.18 and standard npm (for bundled workspace/glob utilities).
Use a repository-local Knip 5/6, --knip-bin, or --download. Knip 6 has additional
Node requirements. Yarn PnP analysis uses the project's Yarn runtime.

Without an existing Knip config, generate an external config that treats all
supported source files as entries, preserving framework/plugin discovery. Each
topmost manifest is an analysis root; nested manifests become analysis workspaces
even without a formal workspace declaration. Nx integrated repositories work
through their central manifest and Knip's Nx plugin.

Candidate means Knip found no usage in the analyzed scope; verify tests/builds
before removal. Ambient types, peers, optional/internal dependencies, config
references, missing installed metadata, and resolution issues require review.
Entire workspace directories and transitive lockfile entries are not removal
targets. Knip can load trusted repository configs/plugins during analysis.

Exit: 0 = analysis completed (including findings); 1 = candidates with
--fail-on-findings; 2 = error/incomplete verification; 130/143 = interrupted.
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
    for (const directory of (process.env.PATH || '').split(path.delimiter)) {
        const file = path.resolve(directory || '.', name);
        try { fs.accessSync(file, fs.constants.X_OK); if (fs.statSync(file).isFile()) return file; } catch { /* next */ }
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
    const paths = [path.dirname(fs.realpathSync(npm)), path.resolve(path.dirname(process.execPath), '../lib/node_modules/npm'), '/usr/share/nodejs/npm'];
    function bundled(name) {
        try { return require(require.resolve(name, { paths })); }
        catch { fail(`Cannot locate npm's bundled ${name}; use a standard Node/npm installation`); }
    }
    semver = bundled('semver'); npa = bundled('npm-package-arg');
    const minimatch = bundled('minimatch'); match = minimatch.minimatch || minimatch;
    if (semver.lt(process.versions.node, '18.18.0')) fail('Node.js >=18.18 is required');
    if (!semver.valid(opt.knipVersion) || ![5, 6].includes(semver.major(opt.knipVersion)))
        fail('--knip-version must be an exact Knip 5 or 6 version');
}
function stopChild(signal = 'SIGTERM') {
    if (!activeChild?.pid) return;
    try { process.kill(-activeChild.pid, signal); } catch { try { activeChild.kill(signal); } catch { /* stopped */ } }
}
for (const [signal, code] of [['SIGINT', 130], ['SIGTERM', 143]]) process.on(signal, () => {
    interrupted = code; stopChild(); const timer = setTimeout(() => stopChild('SIGKILL'), 2000); timer.unref();
});

async function run(command, args, cwd, label, env = {}) {
    if (interrupted) fail('Interrupted');
    const number = String(++commandNumber).padStart(4, '0');
    if (reportDir) log(`[${relative(cwd)}] ${label}`);
    const result = await new Promise(resolve => {
        let stdout = '', stderr = '', problem = null, killTimer;
        const child = spawn(command, args, { cwd, detached: true, stdio: ['ignore', 'pipe', 'pipe'],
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
    if (!parseArguments(process.argv.slice(2))) return 0;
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
UNUSED_NODE
