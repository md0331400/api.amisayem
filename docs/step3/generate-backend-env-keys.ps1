<#
.SYNOPSIS
    Generates the five secret values the Sayem WebStore backend needs as Vercel environment
    variables. Writes them to ONE local file. Never prints a secret to the console.

.DESCRIPTION
    What this script does, and what it is built to match:

      ADMIN_CHALLENGE_HMAC_KEY      32 random bytes, Base64  (44 chars)
      TOTP_MASTER_KEY               32 random bytes, Base64  (44 chars) - MUST decode to exactly
                                    32 bytes; lib/totp.js:97-101 throws otherwise
      ADMIN_SESSION_SIGNING_KEY     32 random bytes, Base64  (44 chars)
      SERVICE_API_TOKEN             32 random bytes, Base64  (44 chars)
      ADMIN_PASSWORD_VERIFIER       scrypt$32768$8$1$<16-byte salt B64>$<32-byte hash B64>
                                    produced by calling the project's OWN lib/password.js
                                    (createVerifier + SCRYPT_DEFAULTS), so the format cannot drift
                                    from the source. Self-tested with verifyPassword before saving.

    Randomness: System.Security.Cryptography.RandomNumberGenerator (the Windows CSPRNG). Each key is
    drawn from its own RNG instance and its own 32 bytes - no key is derived from another.

    Secrets never appear in: console output, the PowerShell command line, script arguments,
    PSReadLine history, or the environment. The admin password is typed into a masked
    Read-Host -AsSecureString prompt and travels to Node over STDIN.

    On-disk safety: the output file is created EMPTY, its ACL is locked to your account only,
    the ACL is READ BACK and asserted (inheritance off, no deny rules, exactly one allow rule
    for your SID granting read+write), and only then are the values written - then the ACL is
    verified a second time. Any failure deletes the file, so no secret-bearing file survives.
    The script also refuses to write into a cloud-synced folder (OneDrive, Dropbox, Google
    Drive, iCloud), because a sync client would upload it.

    This script does NOT touch Vercel, does NOT modify any source file, does NOT deploy, and does
    NOT invent values - every value is generated on your machine at run time.

.PARAMETER ProjectPath
    Folder that contains the extracted backend (the one holding lib\password.js).

.PARAMETER OutFile
    Where the five values are written. Default: backend-env-values.txt in your user profile.

.EXAMPLE
    PS> .\generate-backend-env-keys.ps1 -ProjectPath "$HOME\Downloads\apiamisayem"

.NOTES
    Requires: Windows PowerShell 5.1 or PowerShell 7+, and Node.js >= 20 on PATH.
    Delete the output file as soon as the values are in Vercel (the script reminds you how).
#>

#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $ProjectPath,

    [Parameter(Mandatory = $false)]
    [string] $OutFile = (Join-Path $HOME 'backend-env-values.txt')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# --------------------------------------------------------------------------- helpers

function New-Key32 {
    <# 32 cryptographically secure random bytes, Base64-encoded. One fresh RNG per call. #>
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $bytes = New-Object byte[] 32
        $rng.GetBytes($bytes)
        return [Convert]::ToBase64String($bytes)
    }
    finally { $rng.Dispose() }
}

function Get-Fingerprint {
    <# First 8 hex chars of SHA-256. Safe to display: it cannot be reversed into the value. #>
    param([string] $Value)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Value))
        return (([BitConverter]::ToString($hash)) -replace '-', '').Substring(0, 8).ToLowerInvariant()
    }
    finally { $sha.Dispose() }
}

function ConvertTo-PlainText {
    <# SecureString -> string, freeing the unmanaged BSTR immediately. #>
    param([System.Security SecureString] $Secure)
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secure)
    try { return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

function Get-SecureAclStatus {
    <#
    Reads the ACL BACK from disk. An exit code is not evidence, so this returns the string 'ok'
    only when every one of these holds - otherwise it returns the reason, which the caller reports:
      - inheritance is disabled (the file no longer takes its folder's permissions)
      - there are no Deny rules
      - there is exactly ONE Allow rule
      - that rule belongs to the current user, compared as a SID (not a display name, which can
        differ on domain / Entra ID accounts and can be ambiguous)
      - the rule grants read AND write, so the cleanup step can still delete the file
    #>
    param([string] $Path, [string] $OwnerSid)
    try {
        $acl = Get-Acl -LiteralPath $Path
        if (-not $acl.AreAccessRulesProtected) { return 'inheritance-is-still-enabled' }
        $deny = @($acl.Access | Where-Object { $_.AccessControlType -ne 'Allow' })
        if ($deny.Count -gt 0) { return "unexpected-deny-rules-$($deny.Count)" }
        $rules = @($acl.Access | Where-Object { $_.AccessControlType -eq 'Allow' })
        if ($rules.Count -ne 1) { return "expected-1-allow-rule-found-$($rules.Count)" }
        $sidText = ''
        try { $sidText = $rules[0].IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value }
        catch { return 'rule-identity-could-not-be-resolved-to-a-sid' }
        if ($sidText -ne $OwnerSid) { return "rule-belongs-to-sid-$sidText-not-to-you" }
        $mask      = [System.Security.AccessControl.FileSystemRights]$rules[0].FileSystemRights
        $needRead  = [System.Security.AccessControl.FileSystemRights]::Read
        $needWrite = [System.Security.AccessControl.FileSystemRights]::Write
        if (($mask -band $needRead)  -ne $needRead)  { return 'rule-does-not-grant-read' }
        if (($mask -band $needWrite) -ne $needWrite) { return 'rule-does-not-grant-write' }
        return 'ok'
    }
    catch { return "acl-could-not-be-read: $($_.Exception.Message)" }
}

function Set-SecureAcl {
    <#
    Replaces the DACL: inheritance off, then exactly one FullControl rule for the current user.
    Starts from the file's real ACL (Get-Acl) so owner and group are left alone.
    Primary path is Set-Acl; if that throws, it falls back to icacls WITH $LASTEXITCODE checked.
    Returns 'set-acl' / 'icacls' on success, or 'both-methods-failed (...)' - and the caller still
    verifies by reading the ACL back, because a zero exit code does not prove the ACL is right.
    #>
    param([string] $Path, [string] $OwnerSid)
    try {
        $sid  = New-Object System.Security.Principal.SecurityIdentifier($OwnerSid)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'Allow')
        $acl  = Get-Acl -LiteralPath $Path
        $acl.SetAccessRuleProtection($true, $false)          # protected = inherit nothing, keep nothing
        foreach ($existing in @($acl.Access)) { $acl.RemoveAccessRule($existing) | Out-Null }
        $acl.AddAccessRule($rule)
        Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
        return 'set-acl'
    }
    catch {
        $setAclError = $_.Exception.Message
        if (-not (Get-Command icacls -ErrorAction SilentlyContinue)) {
            return "both-methods-failed (Set-Acl: $setAclError / icacls is not available on this system)"
        }
        $icaclsExit = -1
        try {
            & icacls $Path /inheritance:r /grant:r "*${OwnerSid}:(F)" /q 2>&1 | Out-Null
            $icaclsExit = $LASTEXITCODE          # checked explicitly - never assumed to be 0
        }
        catch {
            return "both-methods-failed (Set-Acl: $setAclError / icacls threw: $($_.Exception.Message))"
        }
        if ($icaclsExit -ne 0) {
            return "both-methods-failed (Set-Acl: $setAclError / icacls exit code: $icaclsExit)"
        }
        return 'icacls'
    }
}

function Write-Step { param([string] $Message) Write-Host "  $Message" -ForegroundColor Cyan }
function Write-Ok   { param([string] $Message) Write-Host "  [ok] $Message" -ForegroundColor Green }
function Write-Bad  { param([string] $Message) Write-Host "  [FAIL] $Message" -ForegroundColor Red }

# --------------------------------------------------------------------------- preflight

Write-Host ''
Write-Host 'Sayem WebStore backend - environment key generator' -ForegroundColor White
Write-Host 'Generates 5 values locally. Nothing is printed, uploaded, deployed or modified.' -ForegroundColor DarkGray
Write-Host ''

if (-not (Test-Path -LiteralPath $ProjectPath)) {
    Write-Bad "The folder '$ProjectPath' does not exist."
    Write-Host '      Point -ProjectPath at the folder you extracted apiamisayem.zip into.' -ForegroundColor Yellow
    exit 1
}
$ProjectPath = (Resolve-Path -LiteralPath $ProjectPath).Path
$passwordModule = Join-Path $ProjectPath 'lib\password.js'

if (-not (Test-Path -LiteralPath $passwordModule)) {
    Write-Bad "lib\password.js not found under '$ProjectPath'."
    Write-Host '      Point -ProjectPath at the folder you extracted apiamisayem.zip into.' -ForegroundColor Yellow
    exit 1
}
Write-Ok "backend source found: $ProjectPath"

$nodeCommand = Get-Command node -ErrorAction SilentlyContinue
if (-not $nodeCommand) {
    Write-Bad 'Node.js was not found on PATH. Install Node 20 LTS or newer, then reopen PowerShell.'
    exit 1
}
$nodeVersion = ((& node -v 2>$null) | Out-String).Trim()
$nodeExit = $LASTEXITCODE                    # checked explicitly - never assumed to be 0
$versionParsed = $nodeVersion -match '^v(\d+)\.'
if ($nodeExit -ne 0 -or -not $versionParsed) {
    Write-Bad "node -v failed (exit code $nodeExit, output '$nodeVersion')."
    Write-Host '      Node.js is on PATH but did not report a version. Reinstall Node 20 LTS or newer,' -ForegroundColor Yellow
    Write-Host '      then reopen PowerShell. Nothing was generated.' -ForegroundColor Yellow
    exit 1
}
$nodeMajor = [int]$Matches[1]
if ($nodeMajor -lt 20) {
    Write-Bad "Node $nodeVersion is too old - the backend requires >= 20 (package.json engines)."
    exit 1
}
Write-Ok "node $nodeVersion"

if (Test-Path -LiteralPath $OutFile) {
    Write-Bad "Refusing to overwrite an existing file: $OutFile"
    Write-Host '      Move or delete it first, or pass a different -OutFile.' -ForegroundColor Yellow
    exit 1
}

$outParent = Split-Path -Parent $OutFile
if ([string]::IsNullOrEmpty($outParent)) { $outParent = (Get-Location).Path }
if (-not (Test-Path -LiteralPath $outParent)) {
    Write-Bad "The folder for -OutFile does not exist: $outParent"
    exit 1
}
$OutFile = Join-Path (Resolve-Path -LiteralPath $outParent).Path (Split-Path -Leaf $OutFile)

# A secret file inside a cloud-synced folder gets uploaded by the sync client. Refuse, fail closed.
$syncRoots = @()
foreach ($var in 'OneDrive', 'OneDriveCommercial', 'OneDriveConsumer', 'Dropbox') {
    $value = [Environment]::GetEnvironmentVariable($var)
    if ($value) { $syncRoots += [System.IO.Path]::GetFullPath($value).TrimEnd('\') }
}
$syncHit = $null
foreach ($root in ($syncRoots | Select-Object -Unique)) {
    if ($root -and $OutFile.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { $syncHit = $root; break }
}
if (-not $syncHit) {
    foreach ($marker in 'OneDrive', 'Dropbox', 'Google Drive', 'GoogleDrive', 'iCloudDrive') {
        if ($OutFile -like "*$marker*") { $syncHit = $marker; break }
    }
}
if ($syncHit) {
    Write-Bad "Refusing to write secrets into a cloud-synced location: $syncHit"
    Write-Host '      A sync client would upload this file. Pick a folder that is not synced, e.g.:' -ForegroundColor Yellow
    Write-Host '        -OutFile "$env:LOCALAPPDATA\backend-env-values.txt"' -ForegroundColor Yellow
    exit 1
}

# --------------------------------------------------------------------------- 1. the four random keys

Write-Host ''
Write-Step 'Generating four independent 32-byte random keys (Windows CSPRNG)...'

$challengeKey  = New-Key32   # -> ADMIN_CHALLENGE_HMAC_KEY
$totpMasterKey = New-Key32   # -> TOTP_MASTER_KEY
$sessionKey    = New-Key32   # -> ADMIN_SESSION_SIGNING_KEY
$serviceToken  = New-Key32   # -> SERVICE_API_TOKEN

foreach ($pair in @(
        @{ Name = 'ADMIN_CHALLENGE_HMAC_KEY';  Value = $challengeKey },
        @{ Name = 'TOTP_MASTER_KEY';           Value = $totpMasterKey },
        @{ Name = 'ADMIN_SESSION_SIGNING_KEY'; Value = $sessionKey },
        @{ Name = 'SERVICE_API_TOKEN';         Value = $serviceToken }
    )) {
    $decoded = [Convert]::FromBase64String($pair.Value)
    if ($pair.Value.Length -ne 44 -or $decoded.Length -ne 32) {
        Write-Bad "$($pair.Name) did not encode to 32 bytes - aborting."
        exit 1
    }
}
$distinct = @($challengeKey, $totpMasterKey, $sessionKey, $serviceToken | Select-Object -Unique).Count
if ($distinct -ne 4) { Write-Bad 'Two keys came out identical - aborting.'; exit 1 }
Write-Ok '4 keys generated, all 44 chars, all decoding to exactly 32 bytes, all distinct'

# --------------------------------------------------------------------------- 2. the password verifier

Write-Host ''
Write-Step 'Admin password for ADMIN_PASSWORD_VERIFIER (break-glass credential).'
Write-Host '        Rules from lib/password.js: 6-128 characters. Use a long passphrase you do' -ForegroundColor DarkGray
Write-Host '        not reuse anywhere: this value protects the admin login if RTDB is unusable.' -ForegroundColor DarkGray
Write-Host '        The password is masked, is not stored in history, and is never displayed.' -ForegroundColor DarkGray

$first = Read-Host '        Enter the new admin password' -AsSecureString
$second = Read-Host '        Repeat it to confirm' -AsSecureString
$plainFirst = ConvertTo-PlainText $first
$plainSecond = ConvertTo-PlainText $second
$match = ($plainFirst -ceq $plainSecond)
$plainSecond = $null
if (-not $match) {
    $plainFirst = $null
    Write-Bad 'The two entries did not match. Nothing was written. Run the script again.'
    exit 1
}

# The helper is written to a TEMP file (never into the project) and deleted in the finally block.
# It calls the project's own createVerifier/verifyPassword, so the scrypt parameters and the
# `scrypt$N$r$p$salt$hash` string format come from the source itself.
$tempScript = Join-Path ([System.IO.Path]::GetTempPath()) ("bk-verifier-" + [Guid]::NewGuid().ToString('N') + '.mjs')
$helper = @'
import { pathToFileURL } from 'node:url';
const mod = await import(pathToFileURL(process.env.BK_PROJECT + '/lib/password.js').href);
let pw = '';
process.stdin.setEncoding('utf8');
for await (const chunk of process.stdin) pw += chunk;
pw = pw.replace(/[\r\n]+$/, '');
const policyFailure = mod.passwordPolicyFailure(pw);
if (policyFailure) {
  process.stdout.write(JSON.stringify({ ok: false, error: 'password-policy:' + policyFailure }));
  process.exit(0);
}
let verifier = null;
let verifies = false;
let rejectsWrong = false;
try {
  verifier = mod.createVerifier(pw, mod.SCRYPT_DEFAULTS);
  verifies = mod.verifyPassword(verifier, pw);
  rejectsWrong = !mod.verifyPassword(verifier, pw + 'X');
} finally {
  pw = '';
}
const parsed = mod.parseVerifier(verifier);
process.stdout.write(JSON.stringify({
  ok: Boolean(verifier) && verifies && rejectsWrong && Boolean(parsed),
  verifier,
  selfTest: { verifiesCorrectPassword: verifies, rejectsWrongPassword: rejectsWrong },
  format: parsed ? { alg: parsed.alg, N: parsed.N, r: parsed.r, p: parsed.p, saltBytes: parsed.salt.length, hashBytes: parsed.hash.length } : null,
  defaults: mod.SCRYPT_DEFAULTS
}));
'@

$verifier = $null
$selfTest = $null
$format = $null
try {
    [System.IO.File]::WriteAllText($tempScript, $helper, (New-Object System.Text.UTF8Encoding($false)))
    $env:BK_PROJECT = $ProjectPath   # a path, not a secret

    # PowerShell encodes pipeline input to native apps with $OutputEncoding. Force UTF-8 without a
    # BOM so the bytes Node reads are exactly the bytes lib/password.js will hash.
    $previousOutputEncoding = $OutputEncoding
    $OutputEncoding = New-Object System.Text.UTF8Encoding($false)
    $nodeExit = -1
    try {
        $raw = ($plainFirst | & node $tempScript | Out-String).Trim()
        $nodeExit = $LASTEXITCODE            # checked explicitly - never assumed to be 0
    }
    finally { $OutputEncoding = $previousOutputEncoding }

    if ($nodeExit -ne 0) {
        Write-Bad "node exited with code $nodeExit while building the verifier."
        Write-Host '      The usual cause is an incomplete backend folder: lib\password.js must be' -ForegroundColor Yellow
        Write-Host '      importable. Nothing was written and your password was not stored anywhere.' -ForegroundColor Yellow
        exit 1
    }
    if (-not $raw) {
        Write-Bad "node exited 0 but produced no output (exit code $nodeExit)."
        Write-Host '      Check that the project folder is complete. Nothing was written.' -ForegroundColor Yellow
        exit 1
    }
    $result = $raw | ConvertFrom-Json
    if (-not $result.ok) {
        # Set-StrictMode makes a missing property fatal, so probe before reading it.
        $reason = 'unknown (the helper reported ok:false without a reason)'
        if ($result.PSObject.Properties['error']) { $reason = [string]$result.error }
        Write-Bad "The verifier was not created: $reason"
        Write-Host '      lib/password.js accepts 6-128 characters. Nothing was written.' -ForegroundColor Yellow
        exit 1
    }
    $verifier = [string]$result.verifier
    if (-not $result.PSObject.Properties['selfTest'] -or -not $result.PSObject.Properties['format']) {
        Write-Bad 'The helper returned ok:true but no self-test data - aborting without writing.'
        exit 1
    }
    $selfTest = $result.selfTest
    $format = $result.format
}
finally {
    $plainFirst = $null
    Remove-Item -LiteralPath $tempScript -Force -ErrorAction SilentlyContinue
    Remove-Item Env:\BK_PROJECT -ErrorAction SilentlyContinue
}

if ($verifier -notmatch '^scrypt\$32768\$8\$1\$[A-Za-z0-9+/]{22}==\$[A-Za-z0-9+/]{43}=$') {
    Write-Bad 'The verifier does not match the expected scrypt format - aborting without writing.'
    exit 1
}
Write-Ok ('verifier built by lib/password.js: scrypt N=' + $format.N + ' r=' + $format.r + ' p=' + $format.p +
          ', salt=' + $format.saltBytes + 'B, hash=' + $format.hashBytes + 'B, ' + $verifier.Length + ' chars')
Write-Ok ('self-test: verifies the correct password = ' + $selfTest.verifiesCorrectPassword +
          ', rejects a wrong password = ' + $selfTest.rejectsWrongPassword)

# --------------------------------------------------------------------------- 3. write the file

$lines = @(
    '# Sayem WebStore backend - Vercel environment variable VALUES',
    '# Generated locally on ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'),
    '# Copy each value into Vercel > project "api.amisayem" > Settings > Environment Variables.',
    '# DELETE THIS FILE afterwards:  Remove-Item -Force "' + $OutFile + '"',
    '#',
    '# The four keys are 32 random bytes, Base64 (44 chars). TOTP_MASTER_KEY must decode to',
    '# exactly 32 bytes - lib/totp.js:97-101 throws otherwise.',
    '',
    'ADMIN_PASSWORD_VERIFIER=' + $verifier,
    'ADMIN_CHALLENGE_HMAC_KEY=' + $challengeKey,
    'TOTP_MASTER_KEY=' + $totpMasterKey,
    'ADMIN_SESSION_SIGNING_KEY=' + $sessionKey,
    'SERVICE_API_TOKEN=' + $serviceToken,
    '',
    '# SERVICE_API_TOKEN must be set to the SAME value on the website project too',
    '# (sayem.webstore), or its server-to-server calls get 401 invalid-service-token.',
    ''
)

# Safest ordering: a secret never touches the disk before the ACL has been PROVEN correct.
#   1. create the file EMPTY          (an inherited ACL on an empty file leaks nothing)
#   2. replace its DACL               (inheritance off, one FullControl rule for your SID)
#   3. read the ACL back and assert it (exit codes are not evidence)
#   4. only now write the five values
#   5. re-verify the ACL after the write
# Every failure path below deletes the file, so no secret-bearing file is ever left behind.

$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if ([string]::IsNullOrEmpty($sid)) {
    Write-Bad 'Could not determine your Windows account SID - refusing to write secrets to a file'
    Write-Host '      whose permissions cannot be verified.' -ForegroundColor Yellow
    exit 1
}

function Remove-OutputFile {
    Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $OutFile) {
        Write-Bad "The output file could NOT be deleted: $OutFile"
        Write-Host '      Delete it yourself before continuing. It may contain secrets.' -ForegroundColor Yellow
    }
}

# (1) empty file
try {
    [System.IO.File]::WriteAllText($OutFile, '', (New-Object System.Text.UTF8Encoding($false)))
}
catch {
    Write-Bad "Could not create the output file: $($_.Exception.Message)"
    Remove-OutputFile
    exit 1
}

# (2) + (3) lock it down, then prove it
$method = ''
try { $method = Set-SecureAcl -Path $OutFile -OwnerSid $sid }
catch {
    Remove-OutputFile
    Write-Bad "ACL lockdown threw an unexpected error: $($_.Exception.Message)"
    Write-Host '      The empty file was deleted. NO secret was written.' -ForegroundColor Yellow
    exit 1
}
if ($method -like 'both-methods-failed*') {
    Remove-OutputFile
    Write-Bad "ACL lockdown failed - $method"
    Write-Host '      The empty file was deleted. NO secret was written. Nothing to clean up.' -ForegroundColor Yellow
    exit 1
}
$status = Get-SecureAclStatus -Path $OutFile -OwnerSid $sid
if ($status -ne 'ok') {
    Remove-OutputFile
    Write-Bad "ACL lockdown did not verify: $status"
    Write-Host "      It was applied via $method, but the read-back check failed, so the empty file" -ForegroundColor Yellow
    Write-Host '      was deleted and NO secret was written. Re-run with -OutFile in a normal local' -ForegroundColor Yellow
    Write-Host '      folder (for example $env:LOCALAPPDATA).' -ForegroundColor Yellow
    exit 1
}
Write-Ok "ACL verified BEFORE any secret was written (inheritance off, no deny, 1 allow rule, your SID, read+write; via $method)"

# (4) now - and only now - the values go to disk
try {
    [System.IO.File]::WriteAllLines($OutFile, $lines, (New-Object System.Text.UTF8Encoding($false)))
}
catch {
    Remove-OutputFile
    Write-Bad "Writing the values failed: $($_.Exception.Message)"
    Write-Host '      The file was deleted, so no partial secret remains on disk.' -ForegroundColor Yellow
    exit 1
}

# (5) the write must not have loosened the ACL (FileMode.Create truncates; it does not recreate)
$status = Get-SecureAclStatus -Path $OutFile -OwnerSid $sid
if ($status -ne 'ok') {
    Remove-OutputFile
    Write-Bad "The ACL check failed AFTER the write: $status"
    Write-Host '      The file was deleted rather than left readable by other accounts. Run the script' -ForegroundColor Yellow
    Write-Host '      again with -OutFile pointing at a normal local folder.' -ForegroundColor Yellow
    exit 1
}
Write-Ok "written: $OutFile  (ACL re-verified after the write: inheritance off, only your account)"

# --------------------------------------------------------------------------- 4. report fingerprints only

Write-Host ''
Write-Host '  Fingerprints (safe to keep - they cannot be reversed into the values):' -ForegroundColor White
Write-Host ('    {0,-28} {1,6}  {2}' -f 'VARIABLE', 'CHARS', 'SHA256[:8]') -ForegroundColor DarkGray
foreach ($pair in @(
        @{ Name = 'ADMIN_PASSWORD_VERIFIER';   Value = $verifier },
        @{ Name = 'ADMIN_CHALLENGE_HMAC_KEY';  Value = $challengeKey },
        @{ Name = 'TOTP_MASTER_KEY';           Value = $totpMasterKey },
        @{ Name = 'ADMIN_SESSION_SIGNING_KEY'; Value = $sessionKey },
        @{ Name = 'SERVICE_API_TOKEN';         Value = $serviceToken }
    )) {
    Write-Host ('    {0,-28} {1,6}  {2}' -f $pair.Name, $pair.Value.Length, (Get-Fingerprint $pair.Value))
}

Write-Host ''
Write-Host '  Next steps' -ForegroundColor White
Write-Host ('    1. Open it:  notepad "' + $OutFile + '"') -ForegroundColor DarkGray
Write-Host '    2. In Vercel: project api.amisayem > Settings > Environment Variables.' -ForegroundColor DarkGray
Write-Host '       Add each NAME = VALUE. Mark them Sensitive if your plan offers it.' -ForegroundColor DarkGray
Write-Host '       Apply to Production (and Preview/Development if you use them).' -ForegroundColor DarkGray
Write-Host '    3. Redeploy - env vars do not apply to deployments that already exist.' -ForegroundColor DarkGray
Write-Host ('    4. Delete it:  Remove-Item -Force "' + $OutFile + '"') -ForegroundColor DarkGray
Write-Host '    5. Empty the Recycle Bin, and never paste these values into chat, email or git.' -ForegroundColor DarkGray
Write-Host ''

# Best-effort cleanup. .NET strings are immutable, so this cannot be guaranteed to erase every
# copy from process memory - which is exactly why the values are never printed in the first place.
$verifier = $null; $challengeKey = $null; $totpMasterKey = $null; $sessionKey = $null; $serviceToken = $null
$lines = $null
[GC]::Collect()
