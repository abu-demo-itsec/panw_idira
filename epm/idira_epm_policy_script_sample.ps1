# IDIRA EPM - Policy enforcement script
# exit 0 will enforce the EPM policy
# exit 1 will NOT enforce the EPM policy
# periodicity of the script execution is controlled by the agent configuration parameter 'Heartbeat timeout'

# Name of the Windows local group - Update with the one the user must be a member of
$targetGroup = "Authorized_Users"

try {
    # Check what user is currently connected to the machine via GUI
    $explorerProc = Get-CimInstance Win32_Process -Filter "Name = 'explorer.exe'" | Select-Object -First 1

    if ($null -ne $explorerProc) {
        $owner = Invoke-CimMethod -InputObject $explorerProc -MethodName GetOwner
        $loggedUser = $owner.User

        # Calculate file path for logs to troubleshoot policy enforcement - Currently set to the user's Desktop
        $userProfilePath = (Get-CimInstance Win32_UserProfile | Where-Object { $_.LocalPath -like "*\$loggedUser" }).LocalPath
        $desktopPath = Join-Path -Path $userProfilePath -ChildPath "Desktop"
        $logFile = Join-Path -Path $desktopPath -ChildPath "results_epm.txt"

        # Validate whether user is part of the Windows local group used for authZ
        $isMember = Get-LocalGroupMember -Group $targetGroup -ErrorAction Stop | 
                    Where-Object { $_.Name -like "*\$loggedUser" }

        if ($isMember) {
            # VALID - User is part of the group
            $logContent = @"
===========================================
    IDIRA EPM Policy Enforcement Results
===========================================
User                : $loggedUser
AuthZ Group         : $targetGroup
Results             : SUCCESS (user was found in the local group)
Script result code  : 0
Timestamp           : $(Get-Date -Format "dd/MM/yyyy HH:mm:ss")
===========================================
"@
            # Write output
            $logContent | Out-File -FilePath $logFile -Encoding utf8
            exit 0
        } 
        else {
            # INVALID - User is NOT part of the group
            $logContent = @"
===========================================
    IDIRA EPM Policy Enforcement Results
===========================================
User                : $loggedUser
AuthZ Group         : $targetGroup
Results             : FAILURE (user was NOT found in the local group)
Script result code  : 1
Timestamp           : $(Get-Date -Format "dd/MM/yyyy HH:mm:ss")
===========================================
"@
            # Write output
            $logContent | Out-File -FilePath $logFile -Encoding utf8
            exit 1
        }
    }
    else {
        # No active graphical session found
		"No active graphical session found" | Out-File -FilePath $logFile -Encoding utf8
        exit 1
    }
}
catch {
    # Script error (to be fine-tuned for prod)
	"Script error (to be fine-tuned for prod)" | Out-File -FilePath $logFile -Encoding utf8
    exit 1
}