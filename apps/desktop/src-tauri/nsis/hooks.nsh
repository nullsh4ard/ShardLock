; ShardLock (by NullShard) — NSIS Installer, Standalone Updater & Clean Uninstaller Hooks

!macro NSIS_HOOK_PREINSTALL
  ; Stop running ShardLock processes so upgrades cleanly overwrite all binaries
  nsExec::Exec 'taskkill /F /IM ShardLock.exe'
  nsExec::Exec 'taskkill /F /IM ${MAINBINARYNAME}.exe'
  nsExec::Exec 'taskkill /F /IM shardlock-service.exe'
  nsExec::Exec 'taskkill /F /IM shardlock-watchdog.exe'

  ; Install into C:\Program Files\NullShard\ShardLock\
  StrCpy $INSTDIR "$PROGRAMFILES64\NullShard\ShardLock"
  CreateDirectory "$INSTDIR"
  SetOutPath "$INSTDIR"
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; Create Desktop shortcut pointing to the installed executable
  CreateShortCut "$DESKTOP\ShardLock.lnk" "$INSTDIR\${MAINBINARYNAME}.exe" "" "$INSTDIR\${MAINBINARYNAME}.exe" 0

  ; Install standalone ShardLock Updater in a dedicated folder so it survives app uninstall if requested
  CreateDirectory "$PROGRAMFILES64\NullShard\ShardLock Updater"
  IfFileExists "$INSTDIR\shardlock-updater.exe" 0 +2
    CopyFiles /SILENT "$INSTDIR\shardlock-updater.exe" "$PROGRAMFILES64\NullShard\ShardLock Updater\shardlock-updater.exe"
  IfFileExists "$INSTDIR\icon.ico" 0 +2
    CopyFiles /SILENT "$INSTDIR\icon.ico" "$PROGRAMFILES64\NullShard\ShardLock Updater\icon.ico"

  ; Create Start Menu shortcuts for both ShardLock and ShardLock Updater
  CreateDirectory "$SMPROGRAMS\ShardLock"
  CreateShortCut "$SMPROGRAMS\ShardLock\ShardLock.lnk" "$INSTDIR\${MAINBINARYNAME}.exe" "" "$INSTDIR\${MAINBINARYNAME}.exe" 0
  IfFileExists "$PROGRAMFILES64\NullShard\ShardLock Updater\shardlock-updater.exe" 0 +2
    CreateShortCut "$SMPROGRAMS\ShardLock\ShardLock Updater.lnk" "$PROGRAMFILES64\NullShard\ShardLock Updater\shardlock-updater.exe" "" "$PROGRAMFILES64\NullShard\ShardLock Updater\icon.ico" 0

  ; Start ShardLock automatically on Windows login
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "ShardLock" '"$INSTDIR\${MAINBINARYNAME}.exe"'

  ; Clean any legacy restrictive locks and ensure data folders are writable for standard users
  IfFileExists "$INSTDIR\shardlock-service.exe" 0 +2
    nsExec::ExecToLog '"$INSTDIR\shardlock-service.exe" --install'
  nsExec::Exec 'icacls "$APPDATA\..\Local\NullShard\ShardLock" /grant *S-1-5-32-545:(OI)(CI)M /T'
  nsExec::Exec 'icacls "C:\ProgramData\NullShard\ShardLock" /grant *S-1-5-32-545:(OI)(CI)M /T'

  ; Allow inbound LAN access to Parent Web Dashboard (TCP 8443) and LAN Device Discovery (UDP 48443)
  nsExec::Exec 'netsh advfirewall firewall delete rule name="ShardLock Parent Dashboard"'
  nsExec::Exec 'netsh advfirewall firewall add rule name="ShardLock Parent Dashboard" dir=in action=allow protocol=TCP localport=8443'
  nsExec::Exec 'netsh advfirewall firewall delete rule name="ShardLock LAN Discovery"'
  nsExec::Exec 'netsh advfirewall firewall add rule name="ShardLock LAN Discovery" dir=in action=allow protocol=UDP localport=48443'

  ; Set Windows Apps & Features metadata
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\ShardLock" "Publisher" "NullShard"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\ShardLock" "URLInfoAbout" "https://github.com/nullsh4ard/shardlock"
  IfFileExists "$INSTDIR\uninstaller.ico" 0 +2
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\ShardLock" "DisplayIcon" "$INSTDIR\uninstaller.ico"
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Stop running ShardLock processes, remove firewall rules, and clean up hosts/legacy service entries
  nsExec::Exec 'netsh advfirewall firewall delete rule name="ShardLock Parent Dashboard"'
  nsExec::Exec 'netsh advfirewall firewall delete rule name="ShardLock LAN Discovery"'
  nsExec::Exec 'taskkill /F /IM ShardLock.exe'
  nsExec::Exec 'taskkill /F /IM ${MAINBINARYNAME}.exe'
  nsExec::Exec 'taskkill /F /IM shardlock-service.exe'
  nsExec::Exec 'taskkill /F /IM shardlock-watchdog.exe'

  IfFileExists "$INSTDIR\shardlock-service.exe" 0 +2
    nsExec::Exec '"$INSTDIR\shardlock-service.exe" --cleanup'

  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "ShardLock"

  ; Ask whether to keep ShardLock Updater in Start Menu for future reinstallation (skip prompt during silent upgrades)
  IfSilent keep_updater
  IfFileExists "$PROGRAMFILES64\NullShard\ShardLock Updater\shardlock-updater.exe" 0 keep_updater
    MessageBox MB_YESNO|MB_ICONQUESTION "Do you want to keep ShardLock Updater in your Start Menu so you can reinstall the latest version anytime?" IDYES keep_updater
      Delete "$SMPROGRAMS\ShardLock\ShardLock Updater.lnk"
      RMDir /r "$PROGRAMFILES64\NullShard\ShardLock Updater"
  keep_updater:
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  Delete "$DESKTOP\ShardLock.lnk"
  Delete "$SMPROGRAMS\ShardLock\ShardLock.lnk"
  ; Remove Start Menu folder only if empty (preserves ShardLock Updater.lnk if kept)
  RMDir "$SMPROGRAMS\ShardLock"
!macroend
