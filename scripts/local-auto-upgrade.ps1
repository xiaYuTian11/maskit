#requires -Version 5.1
<#
.SYNOPSIS
  Maskit 本机独立自动升级脚本（构建 -> 备份 -> 目录切换 -> 健康检查 -> 失败自动回滚）。

.DESCRIPTION
  设计目标：不依赖任何 AI 会话 / 终端窗口存活，直接执行即可完成本机最新代码的
  构建、安装、重启与健康检查；任何一步失败（包括新版本启动后没通过健康检查）
  都会自动把安装目录切回升级前的完整备份并重新拉起旧版本，避免客户端一直停机。

  安全机制：
    1. 构建全部在旧版本继续运行期间完成，编译失败不会触碰安装目录；
    2. 切换前对当前安装目录做同盘整目录备份（重命名，毫秒级），并写入升级日志
       journal；若进程在切换中途被强杀或断电，下次运行（或登录时 RunOnce 兜底）
       会自动回滚到备份版本；
    3. 切换后校验文件哈希 + 进程路径 + /healthz + /api/status 版本 + 反向代理状态，
       全部通过才算成功；否则自动回滚并重启旧版本；
    4. 脚本默认把自己托管到独立的隐藏后台进程执行，关闭启动它的终端/AI 会话
       不会打断升级。

  用法：
    .\scripts\local-auto-upgrade.ps1              # 自动定位安装目录并升级到当前仓库最新代码
    .\scripts\local-auto-upgrade.ps1 -NoPull      # 不执行 git pull，直接构建本地工作区
    .\scripts\local-auto-upgrade.ps1 -Verify      # 构建前先跑 scripts\verify-all.py 全量门禁
    .\scripts\local-auto-upgrade.ps1 -Restore     # 手动回滚到最近一次升级备份
    .\scripts\local-auto-upgrade.ps1 -TargetDir "D:\Apps\Maskit"
    .\scripts\local-auto-upgrade.ps1 -Async       # 只启动后台升级并立即返回（看日志跟踪进度）

  也可以直接双击 scripts\local-auto-upgrade.bat（会等待并实时显示进度）。
#>
[CmdletBinding()]
param(
    [string]$TargetDir = "",
    [string]$Python = "",
    [switch]$NoPull,
    [switch]$Verify,
    [switch]$Restore,
    [switch]$Async,
    [switch]$RecoverOnly,
    [switch]$InPlace,
    [string]$LogFile = "",
    [string]$ResultFile = ""
)

$ErrorActionPreference = "Stop"
$script:Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$script:ScriptPath = $MyInvocation.MyCommand.Path
$script:StartedAt = Get-Date
# 注意：下面会用 $script:TargetDir 保存“最终解析出的安装目录”，这里先另存命令行传入值
$script:RequestedTargetDir = $TargetDir

$script:LogFile = $LogFile
$script:ResultFile = $ResultFile
$script:LogWriter = $null
$script:LockStream = $null
$script:TargetDir = ""
$script:BackupDir = ""
$script:StagingDir = ""
$script:JournalPath = ""
$script:OldVersion = ""
$script:NewVersion = ""
$script:CommitSha = ""
$script:RolledBack = $false
$script:FailureMessage = ""
$script:Success = $false
$script:Phase = "init"
$script:InstallTouched = $false
$script:RunOnceName = "MaskitLocalAutoUpgradeRecovery"
$script:HealthTimeoutSec = 120

# ───────────────────────────── 基础工具 ─────────────────────────────

function Get-DefaultLogDir {
    $base = $env:APPDATA
    if (-not $base) { $base = $env:LOCALAPPDATA }
    return (Join-Path (Join-Path $base "Maskit") "upgrade-logs")
}

function Get-DataRoot {
    if ($env:LLM_SHIELD_DATA_DIR) { return $env:LLM_SHIELD_DATA_DIR }
    return (Join-Path $env:APPDATA "Maskit")
}

function Open-LogWriter {
    $dir = Split-Path -Parent $script:LogFile
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
    }
    $stream = [System.IO.File]::Open($script:LogFile, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
    $writer = New-Object System.IO.StreamWriter($stream, (New-Object System.Text.UTF8Encoding($false)))
    $writer.AutoFlush = $true
    $script:LogWriter = $writer
}

function Close-LogWriter {
    try {
        if ($script:LogWriter) { $script:LogWriter.Flush(); $script:LogWriter.Close(); $script:LogWriter = $null }
    } catch { }
}

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $line = "[{0}][{1}] {2}" -f (Get-Date -Format "HH:mm:ss"), $Level, $Message
    if ($script:LogWriter) {
        try { $script:LogWriter.WriteLine($line) } catch { }
    } elseif ($script:LogFile) {
        try { Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8 } catch { }
    }
    try { Write-Host $line } catch { }
}

function Write-RawLogLine {
    param([string]$Line)
    if ($script:LogWriter) {
        try { $script:LogWriter.WriteLine($Line) } catch { }
    } elseif ($script:LogFile) {
        try { Add-Content -LiteralPath $script:LogFile -Value $Line -Encoding UTF8 } catch { }
    }
    try { Write-Host $Line } catch { }
}

function ConvertTo-ArgString {
    param([string[]]$ArgList)
    $parts = @()
    foreach ($a in $ArgList) {
        if ($null -eq $a) { continue }
        if ($a -match '[\s"]') {
            $escaped = $a -replace '(\\*)"', '$1$1\"'
            $escaped = $escaped -replace '(\\+)$', '$1$1'
            $parts += ('"' + $escaped + '"')
        } else {
            $parts += $a
        }
    }
    return ($parts -join ' ')
}

function Invoke-HttpProbe {
    param(
        [Parameter(Mandatory)][string]$Url,
        [int]$TimeoutMs = 2000,
        [hashtable]$Headers = @{}
    )
    try {
        $req = [System.Net.HttpWebRequest]::Create($Url)
        $req.Method = "GET"
        $req.Proxy = $null
        $req.Timeout = $TimeoutMs
        $req.ReadWriteTimeout = $TimeoutMs
        $req.KeepAlive = $false
        foreach ($k in @($Headers.Keys)) {
            $req.Headers.Add([string]$k, [string]$Headers[$k])
        }
        $resp = $null
        try {
            $resp = $req.GetResponse()
        } catch [System.Net.WebException] {
            if ($_.Exception.Response) { $resp = $_.Exception.Response }
            else { return @{ ok = $false; status = 0; body = "" } }
        }
        if ($resp) {
            $code = [int]$resp.StatusCode
            $sr = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
            $body = $sr.ReadToEnd()
            $sr.Close()
            $resp.Close()
            return @{ ok = $true; status = $code; body = $body }
        }
        return @{ ok = $false; status = 0; body = "" }
    } catch {
        return @{ ok = $false; status = 0; body = "" }
    }
}

# ───────────────────────────── 锁 / 日志 / 备份工具 ─────────────────────────────

function Enter-UpgradeLock {
    $dir = Get-DefaultLogDir
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $lockPath = Join-Path $dir "upgrade.lock"
    try {
        $fs = [System.IO.File]::Open($lockPath, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        $fs.SetLength(0)
        $bytes = [System.Text.Encoding]::UTF8.GetBytes("pid=$PID started=$(Get-Date -Format o)")
        $fs.Write($bytes, 0, $bytes.Length)
        $fs.Flush()
        $script:LockStream = $fs
        return $true
    } catch {
        return $false
    }
}

function Exit-UpgradeLock {
    try {
        if ($script:LockStream) { $script:LockStream.Close(); $script:LockStream = $null }
    } catch { }
}

function Remove-PathWithRetry {
    param([Parameter(Mandatory)][string]$Path, [int]$TimeoutSec = 20)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $last = ""
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        try {
            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
            return
        } catch {
            $last = $_.Exception.Message
            if (Test-Path -LiteralPath $Path -PathType Container) {
                try { cmd /c rmdir /s /q "$Path" 2>$null | Out-Null } catch { }
                if (-not (Test-Path -LiteralPath $Path)) { return }
            }
            Start-Sleep -Milliseconds 400
        }
    }
    throw "删除失败（重试 $TimeoutSec 秒仍被占用）：$Path | $last"
}

function Copy-FileWithRetry {
    param(
        [Parameter(Mandatory)][string]$Source,
        [Parameter(Mandatory)][string]$Destination,
        [int]$TimeoutSec = 20
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $last = ""
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        try {
            Copy-Item -LiteralPath $Source -Destination $Destination -Force -ErrorAction Stop
            return
        } catch {
            $last = $_.Exception.Message
            Start-Sleep -Milliseconds 400
        }
    }
    throw "复制文件失败（重试 $TimeoutSec 秒）：$Destination | $last"
}

function Move-PathWithRetry {
    param(
        [Parameter(Mandatory)][string]$Source,
        [Parameter(Mandatory)][string]$Destination,
        [int]$TimeoutSec = 25
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $last = ""
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        try {
            Move-Item -LiteralPath $Source -Destination $Destination -Force -ErrorAction Stop
            return
        } catch {
            $last = $_.Exception.Message
            Start-Sleep -Milliseconds 300
        }
    }
    throw "移动目录失败（重试 $TimeoutSec 秒）：$Source -> $Destination | $last"
}

function Install-EngineDir {
    param([Parameter(Mandatory)][string]$SourceDir, [Parameter(Mandatory)][string]$DestDir)
    $stage = "$DestDir.new"
    Remove-PathWithRetry $stage 20
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    Copy-Item -Recurse (Join-Path $SourceDir "_internal") (Join-Path $stage "_internal")
    Copy-Item (Join-Path $SourceDir "MaskitEngine.exe") (Join-Path $stage "MaskitEngine.exe")
    if (-not (Test-Path -LiteralPath (Join-Path $stage "MaskitEngine.exe"))) {
        throw "暂存目录缺少 MaskitEngine.exe：$stage"
    }
    Remove-PathWithRetry $DestDir 20
    Move-Item -Path $stage -Destination $DestDir
    if (-not (Test-Path -LiteralPath (Join-Path $DestDir "MaskitEngine.exe"))) {
        throw "替换后校验失败，缺少 $DestDir\MaskitEngine.exe"
    }
}

# ───────────────────────────── 进程 / 健康检查 ─────────────────────────────

function Wait-AppExited {
    param([int]$TimeoutSec = 25)
    $names = @("Maskit", "MaskitEngine", "LLMShield", "llm-shield", "LLMShieldEngine")
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        $alive = @(Get-Process -Name $names -ErrorAction SilentlyContinue)
        $md = @()
        try {
            $md = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
                    Where-Object { $_.Name -eq "mitmdump.exe" -and $_.CommandLine -like "*transparent.py*" })
        } catch { }
        if ($alive.Count -eq 0 -and $md.Count -eq 0) { return $true }
        Start-Sleep -Milliseconds 250
    }
    return $false
}

function Stop-RunningApp {
    Write-Log "正在停止运行中的 Maskit 进程..."
    foreach ($name in @("Maskit", "MaskitEngine", "LLMShield", "llm-shield", "LLMShieldEngine")) {
        Get-Process -Name $name -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    }
    try {
        $all = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Select-Object ProcessId, Name, CommandLine)
        foreach ($p in $all) {
            if (($p.Name -like "*Maskit*") -or ($p.Name -eq "mitmdump.exe" -and $p.CommandLine -like "*transparent.py*")) {
                Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
            }
        }
    } catch { }
    $exited = Wait-AppExited 25
    if ($exited) { Write-Log "Maskit 进程已全部退出" } else { Write-Log "等待 Maskit 进程退出超时" "WARN" }
    return $exited
}

function Wait-AppHealthy {
    param(
        [Parameter(Mandatory)][string]$TargetDir,
        [string]$ExpectedVersion = "",
        [switch]$AllowAnyVersion,
        [int]$TimeoutSec = 0,
        $LaunchedProc = $null
    )
    if ($TimeoutSec -le 0) { $TimeoutSec = $script:HealthTimeoutSec }
    $exePath = [System.IO.Path]::GetFullPath((Join-Path $TargetDir "Maskit.exe"))
    $engPath = [System.IO.Path]::GetFullPath((Join-Path $TargetDir "resources\engine\MaskitEngine.exe"))
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $lastReason = "等待启动"
    $lastLogAt = -10
    $lastVer = ""
    $lastProxy = $false

    $wantProxy = $true
    try {
        $cfgPath = Join-Path (Get-DataRoot) "config.json"
        if (Test-Path -LiteralPath $cfgPath) {
            $cfg = Get-Content -LiteralPath $cfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $prop = $cfg.PSObject.Properties["auto_start_proxy"]
            if ($prop -and $null -ne $prop.Value) { $wantProxy = [bool]$prop.Value }
        }
    } catch { $wantProxy = $true }

    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        $elapsed = [int]$sw.Elapsed.TotalSeconds
        if ($LaunchedProc) {
            try {
                $LaunchedProc.Refresh()
                if ($LaunchedProc.HasExited) {
                    return @{ ok = $false; reason = ("Maskit.exe 启动后立即退出（退出码 $($LaunchedProc.ExitCode)）"); version = ""; proxyRunning = $false }
                }
            } catch { }
        }
        $appAlive = $false
        foreach ($p in @(Get-Process -Name "Maskit" -ErrorAction SilentlyContinue)) {
            try { if ($p.Path -and ([System.IO.Path]::GetFullPath($p.Path) -ieq $exePath)) { $appAlive = $true } } catch { }
        }
        if (-not $appAlive) {
            $lastReason = "Maskit 进程未运行"
        } else {
            $hz = Invoke-HttpProbe -Url "http://127.0.0.1:5801/healthz" -TimeoutMs 1500
            if (-not ($hz.ok -and $hz.status -eq 200)) {
                $lastReason = "面板 5801 尚未就绪（healthz=$($hz.status)）"
            } else {
                $engAlive = $false
                foreach ($ep in @(Get-Process -Name "MaskitEngine" -ErrorAction SilentlyContinue)) {
                    try { if ($ep.Path -and ([System.IO.Path]::GetFullPath($ep.Path) -ieq $engPath)) { $engAlive = $true } } catch { }
                }
                if (-not $engAlive) {
                    $lastReason = "引擎进程 MaskitEngine 未运行"
                } else {
                    $token = ""
                    try {
                        $tp = Join-Path (Get-DataRoot) "proxy_token"
                        if (Test-Path -LiteralPath $tp) { $token = ([System.IO.File]::ReadAllText($tp)).Trim() }
                    } catch { }
                    $verOk = $false
                    $proxyOk = $false
                    $ver = ""
                    if ($token) {
                        $st = Invoke-HttpProbe -Url "http://127.0.0.1:5801/api/status" -TimeoutMs 2500 -Headers @{ "X-Shield-Token" = $token }
                        if ($st.ok -and $st.status -eq 200) {
                            $j = $null
                            try { $j = $st.body | ConvertFrom-Json } catch { $j = $null }
                            if ($j) {
                                $ver = [string]$j.version
                                $lastVer = $ver
                                if ($AllowAnyVersion -or -not $ExpectedVersion -or $ver -eq $ExpectedVersion) {
                                    $verOk = $true
                                } else {
                                    $lastReason = "运行中的引擎版本为 $ver，预期 $ExpectedVersion"
                                }
                                $proxyOk = [bool]$j.proxy_running
                                $lastProxy = $proxyOk
                            }
                        } else {
                            $lastReason = "api/status 探测失败（status=$($st.status)）"
                        }
                    } else {
                        $lastReason = "尚未生成 proxy_token"
                    }
                    if ($verOk -and ((-not $wantProxy) -or $proxyOk)) {
                        Start-Sleep -Milliseconds 2000
                        $hz2 = Invoke-HttpProbe -Url "http://127.0.0.1:5801/healthz" -TimeoutMs 1500
                        $still = $false
                        foreach ($p in @(Get-Process -Name "Maskit" -ErrorAction SilentlyContinue)) {
                            try { if ($p.Path -and ([System.IO.Path]::GetFullPath($p.Path) -ieq $exePath)) { $still = $true } } catch { }
                        }
                        if ($still -and $hz2.ok -and $hz2.status -eq 200) {
                            return @{ ok = $true; reason = "ok"; version = $ver; proxyRunning = $lastProxy }
                        }
                        $lastReason = "启动后稳定性复检未通过"
                    } elseif ($verOk -and $wantProxy -and -not $proxyOk) {
                        $lastReason = "面板已就绪，等待反向代理自动启动..."
                    }
                }
            }
        }
        if (($elapsed - $lastLogAt) -ge 5) {
            $lastLogAt = $elapsed
            Write-Log ("等待就绪 {0}s: {1}" -f $elapsed, $lastReason)
        }
        Start-Sleep -Milliseconds 800
    }
    return @{ ok = $false; reason = ("等待 {0} 秒仍未通过健康检查：{1}" -f $TimeoutSec, $lastReason); version = $lastVer; proxyRunning = $lastProxy }
}

function Start-AppAndWait {
    param([switch]$AllowAnyVersion, [int]$TimeoutSec = 0, [string]$ExpectedVersion = "")
    if ($TimeoutSec -le 0) { $TimeoutSec = $script:HealthTimeoutSec }
    $exe = Join-Path $script:TargetDir "Maskit.exe"
    if (-not (Test-Path -LiteralPath $exe)) {
        return @{ ok = $false; reason = "找不到 $exe"; version = ""; proxyRunning = $false }
    }
    try {
        $proc = Start-Process -FilePath $exe -PassThru
    } catch {
        return @{ ok = $false; reason = "启动失败：$($_.Exception.Message)"; version = ""; proxyRunning = $false }
    }
    return (Wait-AppHealthy -TargetDir $script:TargetDir -ExpectedVersion $ExpectedVersion -AllowAnyVersion:$AllowAnyVersion -TimeoutSec $TimeoutSec -LaunchedProc $proc)
}

function Get-VersionFromLog {
    # 运行中进程无法查询时（例如升级前客户端已停机），从上次引擎启动日志里取旧版本号
    try {
        $p = Join-Path (Get-DataRoot) "engine-stdout.log"
        if (-not (Test-Path -LiteralPath $p)) { return "" }
        $lines = @(Get-Content -LiteralPath $p -Tail 400 -Encoding UTF8 -ErrorAction SilentlyContinue)
        for ($i = $lines.Count - 1; $i -ge 0; $i--) {
            if ($lines[$i] -match 'Data Maskit v([0-9A-Za-z\.\-]+)') { return $Matches[1] }
        }
    } catch { }
    return ""
}

function Get-RunningVersion {
    try {
        $tp = Join-Path (Get-DataRoot) "proxy_token"
        if (-not (Test-Path -LiteralPath $tp)) { return "" }
        $token = ([System.IO.File]::ReadAllText($tp)).Trim()
        if (-not $token) { return "" }
        $st = Invoke-HttpProbe -Url "http://127.0.0.1:5801/api/status" -TimeoutMs 2000 -Headers @{ "X-Shield-Token" = $token }
        if ($st.ok -and $st.status -eq 200) {
            $j = $st.body | ConvertFrom-Json
            if ($j -and $j.version) { return [string]$j.version }
        }
    } catch { }
    return ""
}

# ───────────────────────────── 安装目录 / 日志 journal ─────────────────────────────

function Get-JournalPathFor {
    param([string]$Target)
    $parent = Split-Path -Parent $Target
    $leaf = Split-Path -Leaf $Target
    return (Join-Path $parent (".{0}.upgrade-journal.json" -f $leaf))
}

function Resolve-TargetDir {
    param([string]$Requested)
    $cands = @()
    if ($Requested) {
        # 显式指定时严格只认该路径，避免参数写错却误改另一套安装目录
        $cands += $Requested
    } elseif ($env:MASKIT_INSTALL_DIR) {
        $cands += $env:MASKIT_INSTALL_DIR
    } else {
        try {
            $proc = Get-Process -Name Maskit -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($proc -and $proc.Path) { $cands += (Split-Path -Parent $proc.Path) }
        } catch { }
        foreach ($hive in @(
            "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
            "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
            "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
        )) {
            try {
                Get-ItemProperty -Path $hive -ErrorAction SilentlyContinue | Where-Object {
                    ($_.DisplayName -like "*Maskit*") -and ($_.InstallLocation)
                } | ForEach-Object {
                    $loc = ([string]$_.InstallLocation).Trim().Trim('"').Trim()
                    if ($loc) { $cands += $loc }
                }
            } catch { }
        }
        if ($env:LOCALAPPDATA) { $cands += (Join-Path $env:LOCALAPPDATA "Programs\Maskit") }
        $cands += "C:\Program Files\Maskit"
    }

    foreach ($c in $cands) {
        if (-not $c) { continue }
        try {
            $p = [System.IO.Path]::GetFullPath($c.Trim().Trim('"').TrimEnd([char[]]@('\', '/')))
        } catch { continue }
        if (Test-Path -LiteralPath (Join-Path $p "Maskit.exe") -PathType Leaf) { return $p }
        # 升级中断时安装目录可能正处于被改名备份的瞬间：通过同目录 journal 仍能识别
        $j = Get-JournalPathFor $p
        if (Test-Path -LiteralPath $j -PathType Leaf) {
            try {
                $jj = Get-Content -LiteralPath $j -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($jj -and $jj.targetDir -and ([System.IO.Path]::GetFullPath([string]$jj.targetDir) -ieq $p)) { return $p }
            } catch { }
        }
    }
    return $null
}

function Test-DirWritable {
    param([string]$Dir)
    if (-not (Test-Path -LiteralPath $Dir -PathType Container)) { return $false }
    $probe = Join-Path $Dir (".maskit-write-test-{0}.tmp" -f $PID)
    try {
        [System.IO.File]::WriteAllText($probe, "ok")
        Remove-Item -LiteralPath $probe -Force -ErrorAction Stop
        return $true
    } catch {
        return $false
    }
}

function Write-Journal {
    param([string]$State, [hashtable]$Extra = @{})
    if (-not $script:JournalPath) { return }
    $j = @{
        schema      = 1
        state       = $State
        time        = (Get-Date -Format o)
        targetDir   = $script:TargetDir
        backupDir   = $script:BackupDir
        stagingDir  = $script:StagingDir
        oldVersion  = $script:OldVersion
        newVersion  = $script:NewVersion
        logFile     = $script:LogFile
        pid         = $PID
    }
    foreach ($k in @($Extra.Keys)) { $j[$k] = $Extra[$k] }
    $json = $j | ConvertTo-Json -Depth 4
    try { [System.IO.File]::WriteAllText($script:JournalPath, $json, (New-Object System.Text.UTF8Encoding($false))) } catch { }
}

function Remove-Journal {
    if ($script:JournalPath -and (Test-Path -LiteralPath $script:JournalPath)) {
        try { Remove-Item -LiteralPath $script:JournalPath -Force -ErrorAction SilentlyContinue } catch { }
    }
}

function Set-RecoveryRunOnce {
    try {
        # 登录恢复兜底优先用稳定系统路径的 PowerShell，避免引用临时/沙箱运行时的解释器路径
        $hostExe = ""
        foreach ($cand in @(
            (Join-Path $env:ProgramFiles "PowerShell\7\pwsh.exe"),
            "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        )) {
            if ($cand -and (Test-Path -LiteralPath $cand -PathType Leaf)) { $hostExe = $cand; break }
        }
        if (-not $hostExe) {
            try { $hostExe = (Get-Process -Id $PID).Path } catch { }
        }
        if (-not $hostExe) { $hostExe = "powershell.exe" }
        $cmd = ConvertTo-ArgString @($hostExe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", $script:ScriptPath, "-InPlace", "-RecoverOnly", "-TargetDir", $script:TargetDir)
        $key = "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
        if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
        Set-ItemProperty -Path $key -Name $script:RunOnceName -Value $cmd
    } catch {
        Write-Log "设置登录恢复兜底失败（不影响升级）：$($_.Exception.Message)" "WARN"
    }
}

function Clear-RecoveryRunOnce {
    try {
        Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce" -Name $script:RunOnceName -ErrorAction SilentlyContinue
    } catch { }
}

function Invoke-RecoveryIfNeeded {
    if (-not $script:JournalPath -or -not (Test-Path -LiteralPath $script:JournalPath)) { return "none" }
    $j = $null
    try { $j = Get-Content -LiteralPath $script:JournalPath -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $j = $null }
    if (-not $j) {
        Remove-Journal
        Clear-RecoveryRunOnce
        return "none"
    }
    Write-Log "检测到上次未完成的升级记录（state=$($j.state), backup=$($j.backupDir)）" "WARN"
    $backup = [string]$j.backupDir
    if ($backup -and (Test-Path -LiteralPath (Join-Path $backup "Maskit.exe") -PathType Leaf)) {
        Write-Log "上次升级未完成，尝试恢复到升级前版本..." "WARN"
        try {
            [void](Stop-RunningApp)
            if (Test-Path -LiteralPath $script:TargetDir) {
                $parent = Split-Path -Parent $script:TargetDir
                $failed = Join-Path $parent (".{0}.failed-{1}" -f (Split-Path -Leaf $script:TargetDir), (Get-Date -Format "yyyyMMdd-HHmmss"))
                Move-PathWithRetry $script:TargetDir $failed 30
                try { Remove-PathWithRetry $failed 20 } catch { }
            }
            Move-PathWithRetry $backup $script:TargetDir 30
            Remove-Journal
            Clear-RecoveryRunOnce
            Write-Log "已恢复升级前版本文件，正在启动 Maskit..."
            $h = Start-AppAndWait -AllowAnyVersion -TimeoutSec $script:HealthTimeoutSec
            if ($h.ok) {
                Write-Log "恢复启动成功（version=$($h.version)）"
            } else {
                Write-Log "恢复文件完成，但启动健康检查未通过：$($h.reason)" "WARN"
            }
            return "recovered"
        } catch {
            Write-Log "恢复过程失败：$($_.Exception.Message)（保留 journal，可重新运行脚本重试）" "ERROR"
            return "recovery_failed"
        }
    } else {
        Write-Log "上次升级尚未触及安装目录，清理残留后继续" "WARN"
        $staging = [string]$j.stagingDir
        if ($staging -and (Test-Path -LiteralPath $staging)) {
            try { Remove-PathWithRetry $staging 20 } catch { Write-Log "清理残留暂存目录失败：$($_.Exception.Message)" "WARN" }
        }
        Remove-Journal
        Clear-RecoveryRunOnce
        return "cleaned"
    }
}

# ───────────────────────────── 工具探测 / 拉取代码 ─────────────────────────────

function Initialize-ToolPath {
    $extra = @()
    foreach ($d in @(
        (Join-Path $env:USERPROFILE ".cargo\bin"),
        "$env:ProgramFiles\nodejs",
        "$env:ProgramFiles\PowerShell\7"
    )) {
        if ($d -and (Test-Path -LiteralPath $d)) { $extra += $d }
    }
    $cur = @(($env:PATH -split ';') | Where-Object { $_ })
    foreach ($d in $extra) {
        if ($cur -notcontains $d) { $cur = @($d) + $cur }
    }
    $env:PATH = ($cur -join ';')
}

function Find-Python313 {
    param([string]$Explicit)
    $cands = New-Object System.Collections.Generic.List[string]
    if ($Explicit) { $cands.Add($Explicit) }
    if ($env:MASKIT_PYTHON) { $cands.Add($env:MASKIT_PYTHON) }
    $probes = @(@("py", "-3.13"), @("py", "-3"), @("py"), @("python"), @("python3"))
    foreach ($spec in $probes) {
        $cmd = Get-Command $spec[0] -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $cmd) { continue }
        $extra = @()
        if ($spec.Count -gt 1) { $extra = $spec[1..($spec.Count - 1)] }
        try {
            $out = & $cmd.Source @extra -c "import sys; print(sys.executable)" 2>$null
            if ($out) {
                foreach ($l in @($out)) {
                    $t = ([string]$l).Trim()
                    if ($t) { $cands.Add($t) }
                }
            }
        } catch { }
    }
    foreach ($p in @(
        (Join-Path $script:Root ".venv\Scripts\python.exe"),
        (Join-Path $script:Root "venv\Scripts\python.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Python\Python313\python.exe"),
        "C:\Python313\python.exe"
    )) {
        if ($p -and (Test-Path -LiteralPath $p)) { $cands.Add($p) }
    }
    $seen = @{}
    foreach ($cand in $cands) {
        if (-not $cand -or $seen.ContainsKey($cand.ToLowerInvariant())) { continue }
        $seen[$cand.ToLowerInvariant()] = $true
        if (-not (Test-Path -LiteralPath $cand)) { continue }
        $probeOut = ""
        $probeCode = 1
        $oldEAP = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $probeOut = (& $cand -c "import sys, flask, mitmproxy, PyInstaller; assert sys.version_info[:2] == (3, 13); print('MASKIT_PY_OK')" 2>&1 | Out-String)
            $probeCode = $LASTEXITCODE
        } catch {
            $probeOut = ""
            $probeCode = 1
        } finally {
            $ErrorActionPreference = $oldEAP
        }
        if ($probeCode -eq 0 -and $probeOut -match '(?m)^\s*MASKIT_PY_OK\s*$') { return $cand }
    }
    return $null
}

function Find-NpmCmd {
    $candidates = @()
    $cmd = Get-Command "npm.cmd" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd -and $cmd.Source) { $candidates += $cmd.Source }
    $cmd2 = Get-Command "npm" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd2 -and $cmd2.Source) {
        $dir = Split-Path -Parent $cmd2.Source
        $c = Join-Path $dir "npm.cmd"
        if (Test-Path -LiteralPath $c) { $candidates += $c }
    }
    foreach ($scope in @("User", "Machine")) {
        $pv = [Environment]::GetEnvironmentVariable("Path", $scope)
        if ($pv) {
            foreach ($dir in ($pv -split ';')) {
                if ($dir -and (Test-Path -LiteralPath (Join-Path $dir.Trim() "npm.cmd"))) {
                    $candidates += (Join-Path $dir.Trim() "npm.cmd")
                }
            }
        }
    }
    if ($env:MASKIT_NPM -and (Test-Path -LiteralPath $env:MASKIT_NPM)) { $candidates += $env:MASKIT_NPM }
    foreach ($p in @(
        "$env:ProgramFiles\nodejs\npm.cmd",
        (Join-Path $env:LOCALAPPDATA "Programs\nodejs\npm.cmd")
    )) {
        if ($p -and (Test-Path -LiteralPath $p)) { $candidates += $p }
    }
    $wg = Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Packages"
    if (Test-Path -LiteralPath $wg) {
        try {
            Get-ChildItem -LiteralPath $wg -Directory -Filter "OpenJS.NodeJS*" -ErrorAction SilentlyContinue | ForEach-Object {
                Get-ChildItem -LiteralPath $_.FullName -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                    $c = Join-Path $_.FullName "npm.cmd"
                    if (Test-Path -LiteralPath $c) { $candidates += $c }
                }
            }
        } catch { }
    }
    foreach ($c in $candidates) {
        if ($c -and (Test-Path -LiteralPath $c)) { return $c }
    }
    return $null
}

function Find-Git {
    if ($env:MASKIT_GIT -and (Test-Path -LiteralPath $env:MASKIT_GIT)) { return $env:MASKIT_GIT }
    $cmd = Get-Command "git" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd -and $cmd.Source) { return $cmd.Source }
    foreach ($p in @("$env:ProgramFiles\Git\cmd\git.exe", "$env:ProgramFiles\Git\bin\git.exe")) {
        if ($p -and (Test-Path -LiteralPath $p)) { return $p }
    }
    return $null
}

function Invoke-LoggedCommand {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$ArgumentList = @(),
        [string]$WorkDir = $script:Root,
        [hashtable]$EnvOverrides = @{},
        [string]$Label = ""
    )
    if ($Label) { Write-Log "==> $Label" }
    Write-Log ("执行: {0} {1}" -f $FilePath, (ConvertTo-ArgString $ArgumentList))
    $savedEnv = @{}
    foreach ($k in @($EnvOverrides.Keys)) {
        $savedEnv[$k] = [Environment]::GetEnvironmentVariable($k, "Process")
        [Environment]::SetEnvironmentVariable([string]$k, [string]$EnvOverrides[$k], "Process")
    }
    $oldEAP = $ErrorActionPreference
    $oldLoc = (Get-Location).Path
    $code = 1
    try {
        $ErrorActionPreference = "Continue"
        Set-Location -LiteralPath $WorkDir
        & $FilePath @ArgumentList 2>&1 | ForEach-Object {
            $s = [string]$_
            if ($s.Trim().Length -gt 0) { Write-RawLogLine ("  " + $s) }
        }
        $code = $LASTEXITCODE
        if ($null -eq $code) { $code = 0 }
    } catch {
        Write-Log "命令执行异常：$($_.Exception.Message)" "ERROR"
        $code = 1
    } finally {
        try { Set-Location -LiteralPath $oldLoc } catch { }
        $ErrorActionPreference = $oldEAP
        foreach ($k in @($savedEnv.Keys)) {
            [Environment]::SetEnvironmentVariable([string]$k, $savedEnv[$k], "Process")
        }
    }
    Write-Log "退出码: $code"
    return $code
}

function Invoke-GitPull {
    if ($NoPull) {
        Write-Log "已指定 -NoPull，跳过 git pull"
        return
    }
    $git = Find-Git
    if (-not $git) {
        Write-Log "未找到 git，跳过拉取远程更新（将构建本地代码）" "WARN"
        return
    }
    $oldEAP = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $inside = (& $git -C $script:Root rev-parse --is-inside-work-tree 2>$null | Out-String).Trim()
        if ($inside -ne "true") {
            Write-Log "当前目录不是 git 仓库，跳过 git pull" "WARN"
            return
        }
        $status = (& $git -C $script:Root status --porcelain 2>$null | Out-String).Trim()
        if ($status) {
            Write-Log "工作区存在未提交改动，跳过 git pull（直接构建当前本地工作区代码）" "WARN"
            return
        }
        Write-Log "拉取远程最新代码（git pull --ff-only）..."
        $pullOut = (& $git -C $script:Root pull --ff-only 2>&1 | Out-String)
        $code = $LASTEXITCODE
        foreach ($l in ($pullOut -split "`r?`n")) {
            if ($l.Trim()) { Write-RawLogLine ("  git: " + $l) }
        }
        if ($code -ne 0) {
            Write-Log "git pull 失败（退出码 $code），继续使用本地当前代码构建" "WARN"
        } else {
            Write-Log "git pull 完成"
        }
    } catch {
        Write-Log "git pull 异常：$($_.Exception.Message)，继续使用本地当前代码构建" "WARN"
    } finally {
        $ErrorActionPreference = $oldEAP
    }
}

function Get-GitHeadShort {
    try {
        $git = Find-Git
        if (-not $git) { return "" }
        $oldEAP = $ErrorActionPreference; $ErrorActionPreference = "Continue"
        $out = (& $git -C $script:Root rev-parse --short HEAD 2>$null | Out-String).Trim()
        $ErrorActionPreference = $oldEAP
        return $out
    } catch { return "" }
}

function Get-GitHeadSubject {
    try {
        $git = Find-Git
        if (-not $git) { return "" }
        $oldEAP = $ErrorActionPreference; $ErrorActionPreference = "Continue"
        $out = (& $git -C $script:Root log -1 --format=%s 2>$null | Out-String).Trim()
        $ErrorActionPreference = $oldEAP
        return $out
    } catch { return "" }
}

function Get-SourceVersion {
    $panel = Join-Path $script:Root "engine\panel.py"
    if (-not (Test-Path -LiteralPath $panel)) { return "" }
    try {
        $txt = [System.IO.File]::ReadAllText($panel)
        if ($txt -match '(?m)^__version__\s*=\s*[''"]([^''"]+)[''"]') { return $Matches[1] }
    } catch { }
    return ""
}

# ───────────────────────────── 构建 ─────────────────────────────

function Invoke-BuildNewVersion {
    param(
        [Parameter(Mandatory)][string]$PyExe,
        [Parameter(Mandatory)][string]$NpmCmd,
        [switch]$RunVerify
    )
    $frontendDir = Join-Path $script:Root "frontend"
    $tauriCli = Join-Path $frontendDir "node_modules\.bin\tauri.cmd"

    if ($RunVerify) {
        Write-Log "运行全量门禁 scripts\verify-all.py（可能需要数分钟）..."
        $vcode = Invoke-LoggedCommand -FilePath $PyExe -ArgumentList @("scripts\verify-all.py", "--python", $PyExe) -WorkDir $script:Root -Label "verify-all 全量门禁"
        if ($vcode -ne 0) { throw "verify-all 门禁未通过（退出码 $vcode），已中止升级，安装目录未改动" }
    }

    Write-Log "--- [1/3] 构建前端 ---"
    $code = Invoke-LoggedCommand -FilePath $NpmCmd -ArgumentList @("run", "build") -WorkDir $frontendDir -EnvOverrides @{ CODEBUDDY_SAFE_DELETE_ENABLED = "0" } -Label "前端构建 (npm run build)"
    if ($code -ne 0) { throw "前端构建失败（退出码 $code），安装目录未改动" }
    $distIndex = Join-Path $frontendDir "dist\index.html"
    if (-not (Test-Path -LiteralPath $distIndex)) { throw "前端构建产物缺失：$distIndex" }

    Write-Log "--- [2/3] 打包 Python 引擎（PyInstaller）---"
    $distEngine = Join-Path $script:Root "dist_engine"
    $buildEngine = Join-Path $script:Root "build_engine"
    if (Test-Path -LiteralPath $distEngine) { Remove-PathWithRetry $distEngine 60 }
    if (Test-Path -LiteralPath $buildEngine) { Remove-PathWithRetry $buildEngine 60 }
    $code = Invoke-LoggedCommand -FilePath $PyExe -ArgumentList @("-m", "PyInstaller", "engine\maskit-engine.spec", "--noconfirm", "--distpath", "dist_engine", "--workpath", "build_engine") -WorkDir $script:Root -Label "PyInstaller 引擎打包"
    if ($code -ne 0) { throw "引擎打包失败（退出码 $code），安装目录未改动" }
    $engOut = Join-Path $distEngine "MaskitEngine"
    $engExe = Join-Path $engOut "MaskitEngine.exe"
    if (-not (Test-Path -LiteralPath $engExe)) { throw "引擎打包产物缺失：$engExe" }
    if (-not (Test-Path -LiteralPath (Join-Path $engOut "_internal") -PathType Container)) { throw "引擎打包产物缺少 _internal 目录" }

    Write-Log "同步引擎产物到 src-tauri\resources\engine ..."
    $srcEngine = Join-Path $script:Root "src-tauri\resources\engine"
    Install-EngineDir -SourceDir $engOut -DestDir $srcEngine

    Write-Log "--- [3/3] 编译 Tauri 桌面壳 ---"
    if (-not (Test-Path -LiteralPath $tauriCli)) { throw "找不到 tauri CLI：$tauriCli（请先在 frontend 目录执行 npm install）" }
    $code = Invoke-LoggedCommand -FilePath $tauriCli -ArgumentList @("build", "--no-bundle") -WorkDir $script:Root -EnvOverrides @{ TAURI_SIGNING_PRIVATE_KEY_PASSWORD = "" } -Label "Tauri 桌面壳编译"
    if ($code -ne 0) { throw "Tauri 编译失败（退出码 $code），安装目录未改动" }
    $appExe = Join-Path $script:Root "src-tauri\target\release\Maskit.exe"
    if (-not (Test-Path -LiteralPath $appExe)) { throw "Tauri 编译产物缺失：$appExe" }

    $appInfo = Get-Item -LiteralPath $appExe
    $engInfo = Get-Item -LiteralPath $engExe
    Write-Log ("构建完成：Maskit.exe {0} bytes ({1})" -f $appInfo.Length, $appInfo.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss"))
    Write-Log ("构建完成：MaskitEngine.exe {0} bytes ({1})" -f $engInfo.Length, $engInfo.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss"))

    return @{
        AppExe       = $appExe
        EngineOutDir = $engOut
        EngineExe    = $engExe
        PyExe        = $PyExe
    }
}

# ───────────────────────────── NER 模型迁移 / 暂存目录 ─────────────────────────────

function Ensure-LegacyNerMigrated {
    param([Parameter(Mandatory)][string]$InstallDir)
    $legacy = Join-Path $InstallDir "resources\engine\_internal\models\ner_mini_zh"
    if (-not (Test-Path -LiteralPath $legacy -PathType Container)) { return }
    $required = @("model_quantized.onnx", "tokenizer.json", "config.json")
    foreach ($f in $required) {
        if (-not (Test-Path -LiteralPath (Join-Path $legacy $f))) { return }
    }
    $target = Join-Path (Get-DataRoot) "ner-models\ner_mini_zh"
    $targetOk = $true
    foreach ($f in $required) {
        if (-not (Test-Path -LiteralPath (Join-Path $target $f))) { $targetOk = $false }
    }
    if ($targetOk) {
        Write-Log "数据目录已有 NER 模型，无需迁移旧内置模型：$target"
        return
    }
    Write-Log "检测到旧安装目录内置 NER 模型，迁移到数据目录：$target"
    try {
        if (Test-Path -LiteralPath $target) { Remove-PathWithRetry $target 20 }
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target) | Out-Null
        Copy-Item -LiteralPath $legacy -Destination $target -Recurse -Force
        foreach ($f in $required) {
            if (-not (Test-Path -LiteralPath (Join-Path $target $f))) { throw "迁移后缺少 $f" }
        }
        Write-Log "NER 模型迁移完成"
    } catch {
        throw "NER 模型迁移失败（保留旧安装目录不变）：$($_.Exception.Message)"
    }
}

function Copy-DirFast {
    param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Destination)
    if (-not (Test-Path -LiteralPath $Destination)) { New-Item -ItemType Directory -Force -Path $Destination | Out-Null }
    $robocopy = Join-Path $env:SystemRoot "System32\robocopy.exe"
    $args2 = @($Source, $Destination, "/E", "/NFL", "/NDL", "/NJH", "/NJS", "/NP", "/R:2", "/W:1")
    $oldEAP = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $null = & $robocopy @args2 2>&1
        $rc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $oldEAP
    }
    if ($rc -ge 8) { throw "目录复制失败（robocopy 退出码 $rc）：$Source -> $Destination" }
}

function New-StagingInstall {
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$AppExeSrc,
        [Parameter(Mandatory)][string]$EngineOutDir
    )
    $parent = Split-Path -Parent $Target
    $stem = Split-Path -Leaf $Target
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $staging = Join-Path $parent (".{0}.staging-{1}" -f $stem, $stamp)
    if (Test-Path -LiteralPath $staging) { Remove-PathWithRetry $staging 30 }
    New-Item -ItemType Directory -Force -Path $staging | Out-Null

    Write-Log "复制现有安装目录中的其他文件到暂存目录（排除旧 exe / 引擎 / 历史备份）..."
    $robocopy = Join-Path $env:SystemRoot "System32\robocopy.exe"
    $roboArgs = @($Target, $staging, "/E", "/NFL", "/NDL", "/NJH", "/NJS", "/NP", "/R:2", "/W:1")
    foreach ($d in @(
        (Join-Path $Target "resources\engine"),
        (Join-Path $Target "resources\engine.prev"),
        (Join-Path $Target "resources\engine.new")
    )) {
        $roboArgs += @("/XD", $d)
    }
    $roboArgs += @("/XF", "Maskit.exe", "Maskit.exe.bak*")
    $oldEAP = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $null = & $robocopy @roboArgs 2>&1
        $rc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $oldEAP
    }
    if ($rc -ge 8) { throw "复制安装目录到暂存目录失败（robocopy 退出码 $rc）" }

    Write-Log "写入新版本 Maskit.exe 与引擎到暂存目录..."
    $dstExe = Join-Path $staging "Maskit.exe"
    Copy-FileWithRetry $AppExeSrc $dstExe 30
    $dstEngine = Join-Path $staging "resources\engine"
    if (-not (Test-Path -LiteralPath $dstEngine)) { New-Item -ItemType Directory -Force -Path $dstEngine | Out-Null }
    Copy-FileWithRetry (Join-Path $EngineOutDir "MaskitEngine.exe") (Join-Path $dstEngine "MaskitEngine.exe") 30
    Copy-DirFast (Join-Path $EngineOutDir "_internal") (Join-Path $dstEngine "_internal")
    if (-not (Test-Path -LiteralPath (Join-Path $dstEngine "_internal") -PathType Container)) {
        throw "暂存目录缺少引擎 _internal 目录"
    }

    $srcAppSha = (Get-FileHash -LiteralPath $AppExeSrc -Algorithm SHA256).Hash
    $dstAppSha = (Get-FileHash -LiteralPath $dstExe -Algorithm SHA256).Hash
    if ($srcAppSha -ne $dstAppSha) { throw "暂存目录 Maskit.exe 哈希与构建产物不一致" }
    $srcEngSha = (Get-FileHash -LiteralPath (Join-Path $EngineOutDir "MaskitEngine.exe") -Algorithm SHA256).Hash
    $dstEngSha = (Get-FileHash -LiteralPath (Join-Path $dstEngine "MaskitEngine.exe") -Algorithm SHA256).Hash
    if ($srcEngSha -ne $dstEngSha) { throw "暂存目录 MaskitEngine.exe 哈希与打包产物不一致" }

    return @{
        StagingDir = $staging
        Stamp      = $stamp
        AppSha     = $srcAppSha
        EngineSha  = $srcEngSha
    }
}

function Remove-StaleWorkDirs {
    param([string]$Target)
    $parent = Split-Path -Parent $Target
    $stem = Split-Path -Leaf $Target
    try {
        Get-ChildItem -LiteralPath $parent -Force -Directory -ErrorAction SilentlyContinue | Where-Object {
            ($_.Name -like (".{0}.staging-*" -f $stem)) -or ($_.Name -like (".{0}.failed-*" -f $stem))
        } | Where-Object { $_.LastWriteTime -lt (Get-Date).AddHours(-12) } | ForEach-Object {
            try {
                Remove-PathWithRetry $_.FullName 20
                Write-Log "已清理过期临时目录：$($_.Name)"
            } catch {
                Write-Log "清理过期临时目录失败 $($_.Name)：$($_.Exception.Message)" "WARN"
            }
        }
    } catch { }
}

function Prune-OldBackups {
    param([string]$BackupRoot, [int]$Keep = 3)
    if (-not (Test-Path -LiteralPath $BackupRoot)) { return }
    $dirs = @(Get-ChildItem -LiteralPath $BackupRoot -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending)
    $idx = 0
    foreach ($d in $dirs) {
        $idx++
        if ($idx -gt $Keep) {
            try {
                Remove-PathWithRetry $d.FullName 20
                Write-Log "已清理旧备份：$($d.Name)"
            } catch {
                Write-Log "清理旧备份失败 $($d.Name)：$($_.Exception.Message)" "WARN"
            }
        }
    }
}

function Cleanup-StagingDir {
    if ($script:StagingDir -and (Test-Path -LiteralPath $script:StagingDir)) {
        try {
            Remove-PathWithRetry $script:StagingDir 20
            Write-Log "已清理暂存目录：$($script:StagingDir)"
        } catch {
            Write-Log "清理暂存目录失败：$($_.Exception.Message)" "WARN"
        }
    }
}

# ───────────────────────────── 切换 / 回滚 ─────────────────────────────

function Invoke-RollbackFromBackup {
    param([switch]$KeepFailedDir)
    Write-Log "===== 开始自动回滚到升级前版本 =====" "WARN"
    $backup = $script:BackupDir
    if (-not $backup -or -not (Test-Path -LiteralPath (Join-Path $backup "Maskit.exe") -PathType Leaf)) {
        Write-Log "回滚失败：找不到可用备份（$backup）" "ERROR"
        return $false
    }
    $failedDir = ""
    try {
        [void](Stop-RunningApp)
        if (Test-Path -LiteralPath $script:TargetDir) {
            $parent = Split-Path -Parent $script:TargetDir
            $failedDir = Join-Path $parent (".{0}.failed-{1}" -f (Split-Path -Leaf $script:TargetDir), (Get-Date -Format "yyyyMMdd-HHmmss"))
            Write-Log "移走失败的升级目录 -> $failedDir"
            Move-PathWithRetry $script:TargetDir $failedDir 30
        }
        Write-Log "还原升级前备份 -> $script:TargetDir"
        Move-PathWithRetry $backup $script:TargetDir 30
        if (-not (Test-Path -LiteralPath (Join-Path $script:TargetDir "Maskit.exe") -PathType Leaf)) {
            throw "还原后仍找不到 Maskit.exe"
        }
        if (-not (Test-Path -LiteralPath (Join-Path $script:TargetDir "resources\engine\MaskitEngine.exe") -PathType Leaf)) {
            throw "还原后缺少引擎文件 resources\engine\MaskitEngine.exe"
        }
        Remove-Journal
        Clear-RecoveryRunOnce
        Write-Log "升级前版本文件已还原，正在启动 Maskit..."
        $h = Start-AppAndWait -AllowAnyVersion -TimeoutSec $script:HealthTimeoutSec
        if ($h.ok) {
            Write-Log "旧版本已恢复运行（version=$($h.version), proxy_running=$($h.proxyRunning)）"
            if ($failedDir -and -not $KeepFailedDir -and (Test-Path -LiteralPath $failedDir)) {
                try { Remove-PathWithRetry $failedDir 30; Write-Log "已清理失败的升级目录" } catch { Write-Log "清理失败目录失败：$($_.Exception.Message)" "WARN" }
            }
        } else {
            Write-Log "旧版本文件已还原，但启动健康检查未通过：$($h.reason)。请查看日志或手动启动 $($script:TargetDir)\Maskit.exe" "WARN"
        }
        return $true
    } catch {
        Write-Log "自动回滚过程出错：$($_.Exception.Message)" "ERROR"
        return $false
    }
}

function Invoke-RestoreMode {
    $parent = Split-Path -Parent $script:TargetDir
    $stem = Split-Path -Leaf $script:TargetDir
    $backupRoot = Join-Path $parent ("{0}_upgrade_backups" -f $stem)
    $backups = @()
    if (Test-Path -LiteralPath $backupRoot) {
        $backups = @(Get-ChildItem -LiteralPath $backupRoot -Directory -ErrorAction SilentlyContinue | Where-Object {
            (Test-Path -LiteralPath (Join-Path $_.FullName "Maskit.exe") -PathType Leaf) -and
            (Test-Path -LiteralPath (Join-Path $_.FullName "resources\engine\MaskitEngine.exe") -PathType Leaf)
        } | Sort-Object Name -Descending)
    }
    if ($backups.Count -eq 0) {
        Write-Log "未找到可用的升级备份目录：$backupRoot（旧版 local-dev-deploy.ps1 的 _backup 请用该脚本的 -Restore）" "ERROR"
        $script:FailureMessage = "未找到可用的升级备份目录"
        return 1
    }
    $src = $backups[0].FullName
    $script:BackupDir = $src
    Write-Log "准备回滚到最近一次升级备份：$src"
    $ok = Invoke-RollbackFromBackup
    if ($ok) {
        Write-Log "回滚完成"
        return 0
    }
    $script:FailureMessage = "回滚失败"
    return 3
}

function Invoke-SwapAndVerify {
    param($Build, $Stage, [string]$PyExe)
    $parent = Split-Path -Parent $script:TargetDir
    $stem = Split-Path -Leaf $script:TargetDir
    $backupRoot = Join-Path $parent ("{0}_upgrade_backups" -f $stem)
    $backupDir = Join-Path $backupRoot $Stage.Stamp
    if (Test-Path -LiteralPath $backupDir) {
        $backupDir = Join-Path $backupRoot ($Stage.Stamp + "-" + (Get-Random -Minimum 1000 -Maximum 9999))
    }
    $script:BackupDir = $backupDir
    $script:StagingDir = $Stage.StagingDir
    New-Item -ItemType Directory -Force -Path $backupRoot | Out-Null

    Write-Journal -State "swapping"
    Set-RecoveryRunOnce

    Write-Log "停止现有 Maskit 进程（停机窗口开始）..."
    $script:InstallTouched = $true
    $stopped = Stop-RunningApp
    if (-not $stopped) { throw "旧进程未能完全退出，已取消替换（安装目录未改动）" }

    Write-Log "备份当前版本 -> $backupDir"
    Move-PathWithRetry $script:TargetDir $backupDir 30
    if (Test-Path -LiteralPath $script:TargetDir) { throw "备份重命名后目标目录仍存在" }

    Write-Log "启用新版本 -> $script:TargetDir"
    Move-PathWithRetry $Stage.StagingDir $script:TargetDir 30
    $script:StagingDir = ""
    $script:Swapped = $true
    $script:Phase = "verifying"
    Write-Journal -State "verifying"

    Write-Log "校验新版本文件哈希..."
    $appHash = (Get-FileHash -LiteralPath (Join-Path $script:TargetDir "Maskit.exe") -Algorithm SHA256).Hash
    $engHash = (Get-FileHash -LiteralPath (Join-Path $script:TargetDir "resources\engine\MaskitEngine.exe") -Algorithm SHA256).Hash
    if ($appHash -ne $Stage.AppSha) { throw "新版本 Maskit.exe 校验失败（哈希不一致）" }
    if ($engHash -ne $Stage.EngineSha) { throw "新版本 MaskitEngine.exe 校验失败（哈希不一致）" }

    Write-Log "启动新版本 Maskit 并等待健康检查（version=$($script:NewVersion)）..."
    $launchAt = Get-Date
    $proc = Start-Process -FilePath (Join-Path $script:TargetDir "Maskit.exe") -PassThru
    $health = Wait-AppHealthy -TargetDir $script:TargetDir -ExpectedVersion $Build.Version -TimeoutSec $script:HealthTimeoutSec -LaunchedProc $proc
    if (-not $health.ok) {
        throw "新版本启动健康检查失败：$($health.reason)"
    }
    Write-Log ("新版本健康检查通过：version={0}, proxy_running={1}，总耗时约 {2:N1}s" -f $health.version, $health.proxyRunning, ((Get-Date) - $script:StartedAt).TotalSeconds)

    Remove-Journal
    Clear-RecoveryRunOnce
    Prune-OldBackups -BackupRoot $backupRoot -Keep 3

    # 扩展打包不影响客户端结果，尽力而为
    try {
        $packExt = Join-Path $script:Root "scripts\pack-extension.py"
        if ($PyExe -and (Test-Path -LiteralPath $packExt)) {
            $code = Invoke-LoggedCommand -FilePath $PyExe -ArgumentList @("scripts\pack-extension.py") -WorkDir $script:Root -Label "打包浏览器扩展（非关键）"
            if ($code -ne 0) { Write-Log "扩展打包失败（不影响客户端升级结果）" "WARN" }
        }
    } catch {
        Write-Log "扩展打包异常（不影响客户端升级结果）：$($_.Exception.Message)" "WARN"
    }
}

# ───────────────────────────── 主流程 ─────────────────────────────

function Invoke-WorkerMain {
    Write-Log "===== Maskit 本机自动升级启动（独立后台进程 PID=$PID）====="
    Write-Log ("时间: " + (Get-Date -Format "yyyy-MM-dd HH:mm:ss"))
    Write-Log "脚本: $($script:ScriptPath)"
    Write-Log "仓库: $($script:Root)"
    try {
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        [Console]::OutputEncoding = $utf8
        $OutputEncoding = $utf8
        $env:PYTHONIOENCODING = "utf-8"
    } catch { }

    # 由 AI 工具/沙箱进程拉起时，清掉可能污染构建的临时 Python 环境变量
    if ($env:PATH -match 'sandbox_runtime|Doubao') {
        foreach ($v in @("PYTHONPATH", "PYTHONPYCACHEPREFIX", "PYTHONHOME", "PYTHONNOUSERSITE")) {
            if (Test-Path "Env:$v") { Remove-Item "Env:$v" -ErrorAction SilentlyContinue }
        }
        Write-Log "检测到受限运行环境，已清理可能干扰构建的 Python 环境变量"
    }

    if (-not (Enter-UpgradeLock)) {
        throw "已有另一个自动升级进程正在运行（升级锁被占用），请稍后再试"
    }
    try {
        $resolved = Resolve-TargetDir -Requested $script:RequestedTargetDir
        if (-not $resolved) {
            throw "未能定位 Maskit 安装目录，请通过 -TargetDir 指定安装目录或设置 MASKIT_INSTALL_DIR 环境变量"
        }
        $script:TargetDir = $resolved
        $script:JournalPath = Get-JournalPathFor $resolved
        Write-Log "安装目录: $($script:TargetDir)"
        Write-Log "日志文件: $($script:LogFile)"

        if ((Test-Path -LiteralPath $script:TargetDir -PathType Container) -and -not (Test-DirWritable $script:TargetDir)) {
            throw "安装目录不可写：$($script:TargetDir)（请检查权限，或使用管理员身份运行）"
        }

        if ($RecoverOnly) {
            $rec = Invoke-RecoveryIfNeeded
            Write-Log "恢复检查结果: $rec"
            if ($rec -eq "recovered") { $script:RolledBack = $true; return 0 }
            if ($rec -eq "recovery_failed") { $script:FailureMessage = "中断恢复失败"; return 3 }
            return 0
        }

        $rec = Invoke-RecoveryIfNeeded
        if ($rec -eq "recovered") {
            $script:RolledBack = $true
            $script:FailureMessage = "检测到上次升级中断，已自动回滚并重启上一版本；请重新运行升级"
            Write-Log $script:FailureMessage "WARN"
            return 5
        } elseif ($rec -eq "recovery_failed") {
            $script:RolledBack = $false
            $script:FailureMessage = "检测到上次升级中断，但自动恢复失败，请查看日志与备份目录"
            return 3
        }

        if ($Restore) {
            return (Invoke-RestoreMode)
        }

        if (-not (Test-Path -LiteralPath $script:TargetDir -PathType Container)) {
            throw "安装目录不存在：$($script:TargetDir)"
        }

        Initialize-ToolPath
        $pyExe = Find-Python313 -Explicit $Python
        if (-not $pyExe) {
            throw "未找到带 flask + mitmproxy + PyInstaller 的 Python 3.13；可通过 -Python 显式指定解释器路径"
        }
        Write-Log "Python: $pyExe"

        $npmCmd = Find-NpmCmd
        if (-not $npmCmd) { throw "未找到 npm，请先安装 Node.js 或检查 PATH" }
        Write-Log "npm: $npmCmd"
        $npmDir = Split-Path -Parent $npmCmd
        if ($env:PATH -notmatch [regex]::Escape($npmDir)) { $env:PATH = "$npmDir;$env:PATH" }

        $frontendDir = Join-Path $script:Root "frontend"
        $tauriCli = Join-Path $frontendDir "node_modules\.bin\tauri.cmd"
        if (-not (Test-Path -LiteralPath $tauriCli)) {
            Write-Log "未找到 tauri CLI，执行 npm install ..."
            $code = Invoke-LoggedCommand -FilePath $npmCmd -ArgumentList @("install", "--no-audit", "--no-fund") -WorkDir $frontendDir -Label "安装前端依赖 (npm install)"
            if ($code -ne 0 -or -not (Test-Path -LiteralPath $tauriCli)) { throw "前端依赖安装失败，找不到 tauri CLI：$tauriCli" }
        }

        $script:OldVersion = Get-RunningVersion
        if (-not $script:OldVersion) { $script:OldVersion = Get-VersionFromLog }
        if ($script:OldVersion) { Write-Log "升级前版本: $($script:OldVersion)" }

        Invoke-GitPull
        $script:CommitSha = Get-GitHeadShort
        if ($script:CommitSha) { Write-Log ("代码版本: {0} {1}" -f $script:CommitSha, (Get-GitHeadSubject)) }
        $script:NewVersion = Get-SourceVersion
        if (-not $script:NewVersion) { throw "无法从 engine\panel.py 读取版本号" }
        Write-Log "待构建版本: $($script:NewVersion)"

        Write-Log "===== 阶段 1/3：构建新版本（构建期间旧版本保持运行，不影响现有会话）====="
        $build = Invoke-BuildNewVersion -PyExe $pyExe -NpmCmd $npmCmd -RunVerify:$Verify
        $build.Version = $script:NewVersion
        $build.Commit = $script:CommitSha

        Ensure-LegacyNerMigrated -InstallDir $script:TargetDir
        Remove-StaleWorkDirs -Target $script:TargetDir

        Write-Log "===== 阶段 2/3：准备暂存安装目录 ====="
        $stage = New-StagingInstall -Target $script:TargetDir -AppExeSrc $build.AppExe -EngineOutDir $build.EngineOutDir
        $script:StagingDir = $stage.StagingDir
        Write-Log "暂存目录已就绪: $($stage.StagingDir)"

        Write-Log "===== 阶段 3/3：备份切换并验证（停机窗口仅数秒）====="
        Invoke-SwapAndVerify -Build $build -Stage $stage -PyExe $pyExe

        $script:Phase = "done"
        $script:Success = $true
        $script:RolledBack = $false
        $script:FailureMessage = ""
        Write-Log ("===== 升级成功：{0} -> {1}（commit {2}）=====" -f $(if ($script:OldVersion) { $script:OldVersion } else { "未知" }), $script:NewVersion, $script:CommitSha)
        return 0
    } catch {
        $err = $_.Exception.Message
        Write-Log "错误：$err" "ERROR"
        if ($_.ScriptStackTrace) { Write-Log $_.ScriptStackTrace "ERROR" }
        $script:FailureMessage = $err

        if (-not $script:TargetDir) {
            return 1
        }
        if ($script:Swapped -or ($script:BackupDir -and (Test-Path -LiteralPath (Join-Path $script:BackupDir "Maskit.exe") -PathType Leaf))) {
            Write-Log "升级失败，开始自动回滚..." "WARN"
            $ok = Invoke-RollbackFromBackup
            $script:RolledBack = $ok
            if ($ok) { return 2 } else { return 3 }
        }

        # 尚未触及安装目录：清理暂存，确保旧版本处于运行状态
        Cleanup-StagingDir
        Remove-Journal
        Clear-RecoveryRunOnce
        try {
            $exeFull = [System.IO.Path]::GetFullPath((Join-Path $script:TargetDir "Maskit.exe"))
            $appRunning = $false
            foreach ($p in @(Get-Process -Name Maskit -ErrorAction SilentlyContinue)) {
                try { if ($p.Path -and ([System.IO.Path]::GetFullPath($p.Path) -ieq $exeFull)) { $appRunning = $true } } catch { }
            }
            if (-not $appRunning -and (Test-Path -LiteralPath $exeFull -PathType Leaf)) {
                Write-Log "安装目录未改动，尝试启动现有版本确保可用..." "WARN"
                $h = Start-AppAndWait -AllowAnyVersion -TimeoutSec $script:HealthTimeoutSec
                if ($h.ok) { Write-Log "现有版本运行正常（version=$($h.version)）" }
                else { Write-Log "现有版本健康检查未通过：$($h.reason)" "WARN" }
            }
        } catch {
            Write-Log "尝试启动现有版本失败：$($_.Exception.Message)" "WARN"
        }
        $script:RolledBack = $true
        return 2
    } finally {
        Exit-UpgradeLock
    }
}

function Invoke-WorkerEntry {
    if (-not $script:LogFile) {
        $dir = Get-DefaultLogDir
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
        $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
        if ($RecoverOnly) { $script:LogFile = Join-Path $dir ("auto-recovery-$stamp.log") }
        else { $script:LogFile = Join-Path $dir ("auto-upgrade-$stamp.log") }
    }
    if (-not $script:ResultFile) {
        $script:ResultFile = [System.IO.Path]::ChangeExtension($script:LogFile, ".json")
    }
    Open-LogWriter
    $exitCode = 1
    try {
        $exitCode = Invoke-WorkerMain
    } catch {
        $script:FailureMessage = $_.Exception.Message
        Write-Log "未捕获异常：$($_.Exception.Message)" "ERROR"
        $exitCode = 1
    } finally {
        try {
            $now = Get-Date
            $ok = ($exitCode -eq 0)
            $result = @{
                ok            = $ok
                exitCode      = $exitCode
                rolledBack    = [bool]$script:RolledBack
                installTouched = [bool]$script:InstallTouched
                version       = [string]$script:NewVersion
                previousVersion = [string]$script:OldVersion
                commit        = [string]$script:CommitSha
                targetDir     = [string]$script:TargetDir
                logFile       = [string]$script:LogFile
                message       = $(if ($ok) { "升级完成" } else { [string]$script:FailureMessage })
                startedAt     = $script:StartedAt.ToString("yyyy-MM-dd HH:mm:ss")
                finishedAt    = $now.ToString("yyyy-MM-dd HH:mm:ss")
                durationSec   = [math]::Round(($now - $script:StartedAt).TotalSeconds, 1)
            }
            $json = $result | ConvertTo-Json -Depth 4
            try {
                [System.IO.File]::WriteAllText($script:ResultFile, $json, (New-Object System.Text.UTF8Encoding($false)))
            } catch {
                Write-Log "写入结果文件失败：$($_.Exception.Message)" "WARN"
            }
            Write-Log ("===== 结束：exitCode={0}, ok={1}, rolledBack={2}，日志：{3} =====" -f $exitCode, $ok, $script:RolledBack, $script:LogFile)
        } catch { }
        Close-LogWriter
    }
    return $exitCode
}

# ───────────────────────────── 启动器（把真正升级托管给独立后台进程）─────────────────────────────

function Start-UpgradeWorker {
    $logDir = Get-DefaultLogDir
    if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Force -Path $logDir | Out-Null }
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $logPath = Join-Path $logDir ("auto-upgrade-{0}.log" -f $stamp)
    $resultPath = Join-Path $logDir ("auto-upgrade-{0}.json" -f $stamp)
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($logPath, ("[Maskit] 自动升级启动 {0}`r`n" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss")), $enc)

    $hostExe = $null
    try { $hostExe = (Get-Process -Id $PID).Path } catch { }
    if (-not $hostExe -or -not (Test-Path -LiteralPath $hostExe)) { $hostExe = "powershell.exe" }

    $argv = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", $script:ScriptPath, "-InPlace", "-LogFile", $logPath, "-ResultFile", $resultPath)
    if ($script:RequestedTargetDir) { $argv += @("-TargetDir", $script:RequestedTargetDir) }
    if ($Python) { $argv += @("-Python", $Python) }
    if ($NoPull) { $argv += "-NoPull" }
    if ($Verify) { $argv += "-Verify" }
    if ($Restore) { $argv += "-Restore" }

    $argString = ConvertTo-ArgString $argv
    $proc = Start-Process -FilePath $hostExe -ArgumentList $argString -WindowStyle Hidden -PassThru
    return @{ Process = $proc; LogPath = $logPath; ResultPath = $resultPath }
}

function Read-LogLines {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    try {
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8)
        $text = $sr.ReadToEnd()
        $sr.Close()
        $fs.Close()
        return @($text -split "`r?`n")
    } catch {
        return @()
    }
}

# ───────────────────────────── 入口 ─────────────────────────────

if ($MyInvocation.InvocationName -ne '.') {
$runInPlace = [bool]$InPlace
if ($RecoverOnly) { $runInPlace = $true }

if (-not $runInPlace) {
    $info = Start-UpgradeWorker
    $proc = $info.Process
    if ($Async) {
        Write-Host "[Maskit] 自动升级已在独立后台进程启动（PID=$($proc.Id)）"
        Write-Host "[Maskit] 日志: $($info.LogPath)"
        Write-Host "[Maskit] 结果: $($info.ResultPath)"
        exit 0
    }
    Write-Host "[Maskit] 自动升级已在独立后台进程启动（PID=$($proc.Id)），关闭本窗口不会中断升级。"
    Write-Host "[Maskit] 日志: $($info.LogPath)"
    Write-Host ""
    $seen = 0
    while ($true) {
        $lines = @(Read-LogLines -Path $info.LogPath)
        if ($lines.Count -gt $seen) {
            for ($i = $seen; $i -lt $lines.Count; $i++) {
                if ($i -eq ($lines.Count - 1) -and $lines[$i] -eq "") { break }
                Write-Host $lines[$i]
            }
            $seen = $lines.Count
        }
        try { $proc.Refresh() } catch { break }
        if ($proc.HasExited) { break }
        Start-Sleep -Milliseconds 700
    }
    # 输出剩余日志
    $lines = @(Read-LogLines -Path $info.LogPath)
    if ($lines.Count -gt $seen) {
        for ($i = $seen; $i -lt $lines.Count; $i++) {
            if ($i -eq ($lines.Count - 1) -and $lines[$i] -eq "") { break }
            Write-Host $lines[$i]
        }
    }
    Write-Host ""
    $exitCode = 1
    if (Test-Path -LiteralPath $info.ResultPath) {
        try {
            $r = Get-Content -LiteralPath $info.ResultPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $exitCode = [int]$r.exitCode
            if ($r.ok) {
                Write-Host ("[Maskit] 升级成功：{0}（{1}），旧版本备份已保留，可用 -Restore 回滚。" -f $r.version, $r.commit)
            } elseif (-not $r.installTouched) {
                Write-Host ("[Maskit] 升级失败：{0}。安装目录未改动，原有版本不受影响。" -f $r.message)
            } elseif ($r.rolledBack) {
                Write-Host ("[Maskit] 升级未成功：{0}。已自动回滚/保持原版本运行，客户端未停机。" -f $r.message)
            } else {
                Write-Host ("[Maskit] 升级失败：{0}。自动回滚未完成，请查看日志：{1}" -f $r.message, $r.logFile)
            }
        } catch {
            Write-Host "[Maskit] 读取升级结果失败，请查看日志：$($info.LogPath)"
            $exitCode = 1
        }
    } else {
        Write-Host "[Maskit] 后台升级进程未生成结果文件（可能异常退出），请查看日志：$($info.LogPath)"
        $exitCode = 1
    }
    exit $exitCode
}

$workerExit = Invoke-WorkerEntry
exit $workerExit
}
