!ifndef BUILD_UNINSTALLER
!include FileFunc.nsh
!insertmacro DriveSpace

!define SPARKLE_MIN_TEMP_SPACE_MB 1024

!macro customHeader
  Var sparkleServiceWasRunning
!macroend

!macro EnsureTempSpace
  ${DriveSpace} "$TEMP" "/D=F /S=M" $R0
  ${If} $R0 < ${SPARKLE_MIN_TEMP_SPACE_MB}
    MessageBox MB_ICONSTOP "Not enough space in the temp directory. Free at least ${SPARKLE_MIN_TEMP_SPACE_MB} MB on the temp drive or set TEMP/TMP to another drive, then run the installer again."
    Abort
  ${EndIf}
!macroend

!macro ServiceOutputContains NEEDLE RESULT
  StrCpy ${RESULT} "false"
  StrCpy $R5 0
  StrLen $R6 $R3
  StrLen $R8 "${NEEDLE}"
  ${Do}
    StrCpy $R9 $R3 $R8 $R5
    ${If} $R9 == "${NEEDLE}"
      StrCpy ${RESULT} "true"
      ${Break}
    ${EndIf}
    IntOp $R5 $R5 + 1
  ${LoopUntil} $R5 >= $R6
!macroend

!macro QuerySparkleServiceState RESULT
  nsExec::ExecToStack '"$SYSDIR\sc.exe" query SparkleService'
  Pop $R2
  Pop $R3

  StrCpy ${RESULT} "not-installed"
  ${If} $R2 == 0
    !insertmacro ServiceOutputContains "RUNNING" $R4
    ${If} $R4 == "true"
      StrCpy ${RESULT} "running"
    ${Else}
      !insertmacro ServiceOutputContains "STOP_PENDING" $R4
      ${If} $R4 == "true"
        StrCpy ${RESULT} "stop-pending"
      ${Else}
        !insertmacro ServiceOutputContains "STOPPED" $R4
        ${If} $R4 == "true"
          StrCpy ${RESULT} "stopped"
        ${Else}
          StrCpy ${RESULT} "unknown"
        ${EndIf}
      ${EndIf}
    ${EndIf}
  ${EndIf}
!macroend

!macro WaitSparkleServiceStopped
  StrCpy $R0 0
  ${Do}
    !insertmacro QuerySparkleServiceState $R1
    ${If} $R1 == "stopped"
    ${OrIf} $R1 == "not-installed"
      ${Break}
    ${EndIf}
    Sleep 500
    IntOp $R0 $R0 + 1
  ${LoopUntil} $R0 >= 30

  !insertmacro QuerySparkleServiceState $R1
  ${If} $R1 != "stopped"
  ${AndIf} $R1 != "not-installed"
    MessageBox MB_ICONSTOP "SparkleService is still running. Please stop the service and run the installer again."
    Abort
  ${EndIf}
!macroend

!macro DisableSysProxy
  StrCpy $R1 "$INSTDIR\resources\files\sparkle-service.exe"
  ${If} ${FileExists} "$R1"
    DetailPrint "Disabling system proxy: $R1"
    nsExec::ExecToLog '"$R1" sysproxy disable'
    Pop $R2
    ${If} $R2 != 0
      DetailPrint "Disable system proxy exited with code $R2"
    ${EndIf}
  ${EndIf}
!macroend

!macro StopSparkleServiceIfRunning
  !insertmacro QuerySparkleServiceState $R1

  ${If} $R1 != "stopped"
  ${AndIf} $R1 != "not-installed"
    StrCpy $sparkleServiceWasRunning "true"
    DetailPrint "Stopping Sparkle service"
    nsExec::ExecToStack '"$SYSDIR\sc.exe" stop SparkleService'
    Pop $R2
    Pop $R3
    !insertmacro WaitSparkleServiceStopped
    !insertmacro DisableSysProxy
  ${EndIf}
!macroend

!macro QueryWinDivertState RESULT
  nsExec::ExecToStack '"$SYSDIR\sc.exe" query WinDivert'
  Pop $R2
  Pop $R3

  StrCpy ${RESULT} "not-installed"
  ${If} $R2 == 0
    !insertmacro ServiceOutputContains "RUNNING" $R4
    ${If} $R4 == "true"
      StrCpy ${RESULT} "running"
    ${Else}
      !insertmacro ServiceOutputContains "STOP_PENDING" $R4
      ${If} $R4 == "true"
        StrCpy ${RESULT} "stop-pending"
      ${Else}
        !insertmacro ServiceOutputContains "STOPPED" $R4
        ${If} $R4 == "true"
          StrCpy ${RESULT} "stopped"
        ${Else}
          StrCpy ${RESULT} "unknown"
        ${EndIf}
      ${EndIf}
    ${EndIf}
  ${EndIf}
!macroend

!macro WaitWinDivertStopped
  StrCpy $R0 0
  ${Do}
    !insertmacro QueryWinDivertState $R1
    ${If} $R1 == "stopped"
    ${OrIf} $R1 == "not-installed"
      ${Break}
    ${EndIf}
    Sleep 300
    IntOp $R0 $R0 + 1
  ${LoopUntil} $R0 >= 10
!macroend

!macro StopAppProxyIfRunning
  DetailPrint "Stopping SparklePro App Proxy helper, TrafficMonitor, and WinDivert driver"
  nsExec::ExecToStack '"$SYSDIR\taskkill.exe" /F /IM sparkle-app-proxy.exe'
  Pop $R2
  Pop $R3
  nsExec::ExecToStack '"$SYSDIR\taskkill.exe" /F /IM TrafficMonitor.exe'
  Pop $R2
  Pop $R3
  nsExec::ExecToStack '"$SYSDIR\sc.exe" stop WinDivert'
  Pop $R2
  Pop $R3
  !insertmacro WaitWinDivertStopped
!macroend

!macro customInit
  !insertmacro EnsureTempSpace
  StrCpy $sparkleServiceWasRunning "false"
  !insertmacro StopAppProxyIfRunning
  !insertmacro StopSparkleServiceIfRunning
!macroend

!macro customInstall
  ${ifNot} ${isUpdated}
    ; Clear any stale elevate scheduled task from an older path (e.g. portable or unpacked dir).
    ; During in-place auto-updates (${isUpdated}), preserve sparkle-pro-run so NSIS ExecShellAsUser
    ; can re-elevate silently without popping an extra UAC dialog (startup.ts still validates exePath).
    nsExec::ExecToStack '"$SYSDIR\schtasks.exe" /delete /tn "sparkle-pro-run" /f'
    Pop $R2
    Pop $R3
    CreateShortcut "$DESKTOP\${PRODUCT_FILENAME}.lnk" "$INSTDIR\${PRODUCT_FILENAME}.exe"
  ${endIf}

  ${If} $sparkleServiceWasRunning == "true"
    StrCpy $R1 "$INSTDIR\resources\files\sparkle-service.exe"
    ${If} ${FileExists} "$R1"
      DetailPrint "Starting Sparkle service: $R1"
      nsExec::ExecToLog '"$R1" service start'
      Pop $R2
      ${If} $R2 != 0
        DetailPrint "Sparkle service start exited with code $R2"
      ${EndIf}
    ${EndIf}
  ${EndIf}
!macroend

!endif
