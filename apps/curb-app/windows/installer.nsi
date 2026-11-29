; Curb Windows NSIS Installer (All Users default with optional Per-User mode)
; Builds a lightweight single-file setup executable bundling curb-app.exe,
; curb-service.exe, and curb-cli.exe without any WebView2 bootstrapper.

Unicode True
RequestExecutionLevel highest
SetCompressor /SOLID lzma

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "nsDialogs.nsh"
!include "x64.nsh"

!ifndef PRODUCT_VERSION
  !define PRODUCT_VERSION "0.4.23"
!endif
!ifndef BIN_DIR
  !define BIN_DIR "..\..\..\target\release"
!endif
!ifndef OUT_FILE
  !define OUT_FILE "..\..\..\target\release\curb-windows-x64-setup.exe"
!endif

!define PRODUCT_NAME "Curb"
!define PRODUCT_PUBLISHER "Curb"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Curb"

Name "${PRODUCT_NAME} ${PRODUCT_VERSION}"
OutFile "${OUT_FILE}"
InstallDir "$PROGRAMFILES64\Curb"
ShowInstDetails nevershow
ShowUninstDetails nevershow

!define MUI_ICON "..\icons\icon.ico"
!define MUI_UNICON "..\icons\icon.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\curb-app.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch Curb"

!insertmacro MUI_PAGE_WELCOME
Page custom InstallScopePageCreate InstallScopePageLeave
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Var ResetConfig
Var InstallAllUsers
Var IsAdminUser
Var ScopeDialog
Var RadioAllUsers
Var RadioPerUser
Var PerUserWarningLabel
Var AdminHintLabel

Function .onInit
  StrCpy $ResetConfig "0"
  StrCpy $InstallAllUsers "1"

  UserInfo::GetAccountType
  Pop $0
  ${If} $0 == "Admin"
    StrCpy $IsAdminUser "1"
    SetShellVarContext all
    ${If} ${RunningX64}
      SetRegView 64
      StrCpy $INSTDIR "$PROGRAMFILES64\Curb"
    ${Else}
      StrCpy $INSTDIR "$PROGRAMFILES\Curb"
    ${EndIf}
    ReadRegStr $1 HKLM "${UNINST_KEY}" "InstallLocation"
    ${If} $1 != ""
      StrCpy $INSTDIR $1
    ${EndIf}
  ${Else}
    StrCpy $IsAdminUser "0"
    SetShellVarContext current
    ${If} ${RunningX64}
      StrCpy $INSTDIR "$PROGRAMFILES64\Curb"
    ${Else}
      StrCpy $INSTDIR "$PROGRAMFILES\Curb"
    ${EndIf}
  ${EndIf}
FunctionEnd

Function InstallScopePageCreate
  !insertmacro MUI_HEADER_TEXT "Choose Install Scope" "Select whether to install Curb for all users (recommended) or just this account."

  nsDialogs::Create 1018
  Pop $ScopeDialog
  ${If} $ScopeDialog == error
    Abort
  ${EndIf}

  ${NSD_CreateRadioButton} 0 0 100% 14u "Install for all users (Recommended)"
  Pop $RadioAllUsers
  ${NSD_AddStyle} $RadioAllUsers ${WS_GROUP}
  ${NSD_OnClick} $RadioAllUsers OnScopeRadioClick

  ${NSD_CreateLabel} 14u 16u 95% 24u "Installs to Program Files so an administrator can install Curb once and protect any Standard (non-admin) user account on this PC."
  Pop $0

  ${NSD_CreateRadioButton} 0 46u 100% 14u "Install just for me (Per-User — no admin required)"
  Pop $RadioPerUser
  ${NSD_OnClick} $RadioPerUser OnScopeRadioClick

  ${NSD_CreateLabel} 14u 62u 95% 18u "Installs only into this account's %LOCALAPPDATA%\Curb folder."
  Pop $0

  ; Warning/instructions box shown when Per-User is selected
  ${NSD_CreateLabel} 0 84u 100% 56u "IMPORTANT — Per-User Install Instructions:$\r$\n1. For tamper-resistant Full Protection, run this installer inside the Standard (non-admin) account you want protected, then approve one admin UAC prompt in Curb.$\r$\n2. Installing per-user from an Administrator account will NOT put Curb in other users' Start Menu or tray.$\r$\n3. Standard Mode (No Admin) is a voluntary browser proxy only and cannot block games."
  Pop $PerUserWarningLabel
  SetCtlColors $PerUserWarningLabel 0x8A4B00 transparent

  ; Hint shown when a non-admin keeps All Users selected
  ${NSD_CreateLabel} 0 84u 100% 34u "Note: You are currently on a Standard (non-admin) account. Clicking Next with All Users selected will prompt Windows for an Administrator password to continue."
  Pop $AdminHintLabel
  SetCtlColors $AdminHintLabel 0x1F5A96 transparent

  ${If} $InstallAllUsers == "1"
    ${NSD_Check} $RadioAllUsers
  ${Else}
    ${NSD_Check} $RadioPerUser
  ${EndIf}

  Call UpdateScopeUi
  nsDialogs::Show
FunctionEnd

Function OnScopeRadioClick
  ${NSD_GetState} $RadioAllUsers $0
  ${If} $0 == ${BST_CHECKED}
    StrCpy $InstallAllUsers "1"
  ${Else}
    StrCpy $InstallAllUsers "0"
  ${EndIf}
  Call UpdateScopeUi
FunctionEnd

Function UpdateScopeUi
  ${If} $InstallAllUsers == "1"
    ShowWindow $PerUserWarningLabel ${SW_HIDE}
    ${If} $IsAdminUser == "0"
      ShowWindow $AdminHintLabel ${SW_SHOW}
    ${Else}
      ShowWindow $AdminHintLabel ${SW_HIDE}
    ${EndIf}
  ${Else}
    ShowWindow $AdminHintLabel ${SW_HIDE}
    ShowWindow $PerUserWarningLabel ${SW_SHOW}
  ${EndIf}
FunctionEnd

Function InstallScopePageLeave
  ${If} $InstallAllUsers == "1"
    ${If} $IsAdminUser == "0"
      ; Re-launch installer elevated for All Users installation
      ExecShell "runas" "$EXEPATH" ""
      ${If} ${Errors}
        MessageBox MB_ICONEXCLAMATION|MB_OK "Administrator approval is required for an All Users installation. Either approve the Windows UAC prompt or choose 'Install just for me (Per-User)'."
        Abort
      ${EndIf}
      Quit
    ${EndIf}
    SetShellVarContext all
    ${If} ${RunningX64}
      SetRegView 64
      StrCpy $INSTDIR "$PROGRAMFILES64\Curb"
    ${Else}
      StrCpy $INSTDIR "$PROGRAMFILES\Curb"
    ${EndIf}
    ReadRegStr $1 HKLM "${UNINST_KEY}" "InstallLocation"
    ${If} $1 != ""
      StrCpy $INSTDIR $1
    ${EndIf}
  ${Else}
    SetShellVarContext current
    StrCpy $INSTDIR "$LOCALAPPDATA\Curb"
    ReadRegStr $1 HKCU "${UNINST_KEY}" "InstallLocation"
    ${If} $1 != ""
      StrCpy $INSTDIR $1
    ${EndIf}
  ${EndIf}
FunctionEnd

Section "Curb (required)" SecMain
  SectionIn RO

  ; Close any running Curb UI instance so files can be updated cleanly
  nsExec::ExecToStack 'taskkill /F /IM curb-app.exe'
  Pop $0
  Pop $1

  SetOutPath "$INSTDIR"
  File "${BIN_DIR}\curb-app.exe"
  File "..\..\..\README.md"
  File "..\..\..\LICENSE"

  SetOutPath "$INSTDIR\resources"
  File "${BIN_DIR}\curb-service.exe"
  File "${BIN_DIR}\curb-cli.exe"

  SetOutPath "$INSTDIR"
  WriteUninstaller "$INSTDIR\uninstall.exe"

  ; Start Menu shortcut (all users or current user based on SetShellVarContext)
  CreateDirectory "$SMPROGRAMS\Curb"
  CreateShortcut "$SMPROGRAMS\Curb\Curb.lnk" "$INSTDIR\curb-app.exe" "" "$INSTDIR\curb-app.exe" 0

  ${If} $InstallAllUsers == "1"
    ; Machine-wide Add/Remove Programs registration + login tray autostart for all users
    WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "${PRODUCT_NAME}"
    WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${PRODUCT_VERSION}"
    WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "${PRODUCT_PUBLISHER}"
    WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\curb-app.exe"
    WriteRegStr HKLM "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
    WriteRegStr HKLM "${UNINST_KEY}" "InstallScope" "all_users"
    WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
    WriteRegStr HKLM "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
    WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
    WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "Curb" '"$INSTDIR\curb-app.exe"'
  ${Else}
    ; Per-user Add/Remove Programs registration
    WriteRegStr HKCU "${UNINST_KEY}" "DisplayName" "${PRODUCT_NAME}"
    WriteRegStr HKCU "${UNINST_KEY}" "DisplayVersion" "${PRODUCT_VERSION}"
    WriteRegStr HKCU "${UNINST_KEY}" "Publisher" "${PRODUCT_PUBLISHER}"
    WriteRegStr HKCU "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\curb-app.exe"
    WriteRegStr HKCU "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
    WriteRegStr HKCU "${UNINST_KEY}" "InstallScope" "per_user"
    WriteRegStr HKCU "${UNINST_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
    WriteRegStr HKCU "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
    WriteRegDWORD HKCU "${UNINST_KEY}" "NoModify" 1
    WriteRegDWORD HKCU "${UNINST_KEY}" "NoRepair" 1
  ${EndIf}
SectionEnd

Section /o "Reset existing configuration" SecReset
  StrCpy $ResetConfig "1"

  ; Clear per-user Standard Mode state in %LOCALAPPDATA%\Curb
  Delete "$LOCALAPPDATA\Curb\config.json"
  Delete "$LOCALAPPDATA\Curb\auth.json"
  Delete "$LOCALAPPDATA\Curb\standard_mode.flag"

  ; Reset HKCU Windows proxy ONLY if it points to Curb's Standard Mode proxy (127.0.0.1:48921)
  ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Internet Settings" "ProxyServer"
  StrCmp $0 "127.0.0.1:48921" 0 +3
    WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Internet Settings" "ProxyEnable" 0
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Internet Settings" "ProxyServer"
SectionEnd

Section -PostInstall
  ; On upgrade: if Full Protection (C:\ProgramData\Curb\bin\curb-service.exe) is already
  ; installed, refresh the LocalSystem service binary automatically (and reset config if chosen).
  ReadEnvStr $0 "ProgramData"
  StrCmp $0 "" 0 +2
    StrCpy $0 "C:\ProgramData"

  IfFileExists "$0\Curb\bin\curb-service.exe" 0 CheckOrphanReset
    ${If} $ResetConfig == "1"
      ${If} $IsAdminUser == "1"
        nsExec::ExecToStack '"$INSTDIR\resources\curb-cli.exe" install --reset --service-bin "$INSTDIR\resources\curb-service.exe"'
        Pop $1
        Pop $2
      ${Else}
        ExecShellWait "runas" "$INSTDIR\resources\curb-cli.exe" 'install --reset --service-bin "$INSTDIR\resources\curb-service.exe"' SW_HIDE
      ${EndIf}
    ${Else}
      ${If} $IsAdminUser == "1"
        nsExec::ExecToStack '"$INSTDIR\resources\curb-cli.exe" upgrade --service-bin "$INSTDIR\resources\curb-service.exe"'
        Pop $1
        Pop $2
      ${Else}
        ExecShellWait "runas" "$INSTDIR\resources\curb-cli.exe" 'upgrade --service-bin "$INSTDIR\resources\curb-service.exe"' SW_HIDE
      ${EndIf}
    ${EndIf}
    Goto DoneService

  CheckOrphanReset:
    ${If} $ResetConfig == "1"
      IfFileExists "$0\Curb\config.json" DoReset 0
      IfFileExists "$0\Curb\auth.json" DoReset 0
      IfFileExists "$0\Curb\dns_backup.json" DoReset DoneService
      DoReset:
        ${If} $IsAdminUser == "1"
          nsExec::ExecToStack '"$INSTDIR\resources\curb-cli.exe" reset'
          Pop $1
          Pop $2
        ${Else}
          ExecShellWait "runas" "$INSTDIR\resources\curb-cli.exe" "reset" SW_HIDE
        ${EndIf}
    ${EndIf}

  DoneService:
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecMain} "Install the Curb desktop app and background protection service."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecReset} "Clear saved rules, admin password, and DNS backups from previous Curb versions for a clean start."
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Function un.onInit
  ${If} ${RunningX64}
    SetRegView 64
  ${EndIf}
  ReadRegStr $0 HKLM "${UNINST_KEY}" "InstallScope"
  ${If} $0 == "all_users"
    StrCpy $InstallAllUsers "1"
    SetShellVarContext all
  ${Else}
    StrCpy $InstallAllUsers "0"
    SetShellVarContext current
  ${EndIf}
FunctionEnd

Section "Uninstall"
  ; Ensure curb-app.exe is not running
  nsExec::ExecToStack 'taskkill /F /IM curb-app.exe'
  Pop $0
  Pop $1

  ; 1. Delegate per-user desktop cleanup (HKCU Run autostart, Standard Mode proxy,
  ;    standard_mode.flag) to curb-cli.exe unprivileged so it cleans the daily user's HKCU.
  IfFileExists "$INSTDIR\resources\curb-cli.exe" 0 SkipUserCleanup
    nsExec::ExecToStack '"$INSTDIR\resources\curb-cli.exe" uninstall --user-only'
    Pop $0
    Pop $1
  SkipUserCleanup:

  ; 2. If Full Protection (CurbService) was installed in %ProgramData%\Curb, invoke
  ;    curb-cli.exe elevated to stop/remove the service, purge WFP filters, and restore DNS.
  ReadEnvStr $0 "ProgramData"
  StrCmp $0 "" 0 +2
    StrCpy $0 "C:\ProgramData"
  IfFileExists "$0\Curb\bin\curb-cli.exe" 0 SkipServiceCleanup
    UserInfo::GetAccountType
    Pop $1
    ${If} $1 == "Admin"
      nsExec::ExecToStack '"$0\Curb\bin\curb-cli.exe" uninstall'
      Pop $2
      Pop $3
    ${Else}
      ExecShellWait "runas" "$0\Curb\bin\curb-cli.exe" "uninstall" SW_HIDE
    ${EndIf}
  SkipServiceCleanup:

  ; 3. Remove NSIS-installed files, shortcuts, and Add/Remove Programs registration
  Delete "$INSTDIR\curb-app.exe"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\resources\curb-service.exe"
  Delete "$INSTDIR\resources\curb-cli.exe"
  RMDir "$INSTDIR\resources"
  Delete "$INSTDIR\uninstall.exe"

  Delete "$SMPROGRAMS\Curb\Curb.lnk"
  RMDir "$SMPROGRAMS\Curb"

  ${If} $InstallAllUsers == "1"
    DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "Curb"
    DeleteRegKey HKLM "${UNINST_KEY}"
  ${Else}
    DeleteRegKey HKCU "${UNINST_KEY}"
  ${EndIf}
  RMDir "$INSTDIR"
SectionEnd
