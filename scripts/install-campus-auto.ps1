$ErrorActionPreference = 'Stop'
$projectDirectory = Split-Path -Parent $PSScriptRoot
$pythonConsole = Join-Path $projectDirectory '.venv\Scripts\python.exe'
$pythonWindowless = Join-Path $projectDirectory '.venv\Scripts\pythonw.exe'
if (-not (Test-Path -LiteralPath $pythonConsole -PathType Leaf) -or
    -not (Test-Path -LiteralPath $pythonWindowless -PathType Leaf)) {
    throw 'Run setup.cmd before registering the campus network task.'
}

$taskName = 'CampusAutoLogin-Changzhou'
$taskDescription = 'CampusAutoLogin - Check ordinary campus Wi-Fi when Windows connects or the user signs in.'
$currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$ssidJson = & $pythonConsole -c 'import json; from campus_autologin.auto_login import CAMPUS_SSIDS; print(json.dumps(CAMPUS_SSIDS))'
if ($LASTEXITCODE -ne 0) {
    throw 'Could not load the campus Wi-Fi names.'
}
$campusSsids = ConvertFrom-Json -InputObject $ssidJson
$ssidCondition = ($campusSsids | ForEach-Object { "Data[@Name='SSID']='$_'" }) -join ' or '
$channel = 'Microsoft-Windows-WLAN-AutoConfig/Operational'
$subscription = @"
<QueryList><Query Id="0" Path="$channel"><Select Path="$channel">*[System[EventID=8001]] and *[EventData[$ssidCondition]]</Select></Query></QueryList>
"@
$subscriptionXml = [System.Security.SecurityElement]::Escape($subscription.Trim())
$pythonXml = [System.Security.SecurityElement]::Escape($pythonWindowless)
$directoryXml = [System.Security.SecurityElement]::Escape($projectDirectory)
$taskXml = @"
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
    <RegistrationInfo><Description>$taskDescription</Description></RegistrationInfo>
    <Triggers>
        <EventTrigger>
            <Enabled>true</Enabled>
            <Subscription>$subscriptionXml</Subscription>
            <Delay>PT5S</Delay>
        </EventTrigger>
        <LogonTrigger>
            <Enabled>true</Enabled>
            <UserId>$currentSid</UserId>
            <Delay>PT12S</Delay>
        </LogonTrigger>
    </Triggers>
    <Principals>
        <Principal id="CampusUser">
            <UserId>$currentSid</UserId>
            <LogonType>InteractiveToken</LogonType>
            <RunLevel>LeastPrivilege</RunLevel>
        </Principal>
    </Principals>
    <Settings>
        <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
        <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
        <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
        <ExecutionTimeLimit>PT2M</ExecutionTimeLimit>
    </Settings>
    <Actions Context="CampusUser">
        <Exec>
            <Command>$pythonXml</Command>
            <Arguments>-m campus_autologin login-campus-auto</Arguments>
            <WorkingDirectory>$directoryXml</WorkingDirectory>
        </Exec>
    </Actions>
</Task>
"@

$existing = Get-ScheduledTask -TaskPath '\' -TaskName $taskName -ErrorAction SilentlyContinue
if ($existing -and $existing.Description -ne $taskDescription) {
    throw 'A different scheduled task already uses this name.'
}
Register-ScheduledTask -TaskPath '\' -TaskName $taskName -Xml $taskXml -Force
