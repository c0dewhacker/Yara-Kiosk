; Machine-wide data directory used for rules, reports, and settings.
; /dataDirectory=PATH also works for silent and managed installations.

Var YaraKioskDataDirectory
Var YaraKioskDataDirectoryInput

Function YaraKioskResolveDataDirectory
  ${If} $YaraKioskDataDirectory != ""
    Return
  ${EndIf}

  ${GetOptions} $CMDLINE "/dataDirectory=" $YaraKioskDataDirectory
  ${If} $YaraKioskDataDirectory != ""
    Return
  ${EndIf}

  ; Retain an existing machine setting, or migrate the installing user's
  ; previous per-user setting when upgrading from an older installer.
  ReadRegStr $YaraKioskDataDirectory HKLM "Software\YaraKiosk" "DataDirectory"
  ${If} $YaraKioskDataDirectory == ""
    ReadRegStr $YaraKioskDataDirectory HKCU "Software\YaraKiosk" "DataDirectory"
  ${EndIf}
  ${If} $YaraKioskDataDirectory == ""
    StrCpy $YaraKioskDataDirectory "$COMMONAPPDATA\YaraKiosk"
  ${EndIf}
FunctionEnd

Function YaraKioskDataPageCreate
  ${If} ${Silent}
  ${OrIf} $PassiveMode = 1
  ${OrIf} $UpdateMode = 1
    Abort
  ${EndIf}

  Call YaraKioskResolveDataDirectory
  nsDialogs::Create 1018
  Pop $0
  ${If} $0 == error
    Abort
  ${EndIf}

  ${NSD_CreateLabel} 0 0 100% 26u "Choose a shared data directory for all Windows users. Rules, reports, and settings are stored here."
  Pop $0
  ${NSD_CreateDirRequest} 0 34u 78% 13u "$YaraKioskDataDirectory"
  Pop $YaraKioskDataDirectoryInput
  ${NSD_CreateBrowseButton} 80% 33u 20% 15u "Browse..."
  Pop $0
  ${NSD_OnClick} $0 YaraKioskBrowseDataDirectory
  nsDialogs::Show
FunctionEnd

Function YaraKioskBrowseDataDirectory
  nsDialogs::SelectFolderDialog "Select shared data directory" "$YaraKioskDataDirectory"
  Pop $0
  ${If} $0 != error
    ${NSD_SetText} $YaraKioskDataDirectoryInput $0
  ${EndIf}
FunctionEnd

Function YaraKioskDataPageLeave
  ${NSD_GetText} $YaraKioskDataDirectoryInput $YaraKioskDataDirectory
  ${If} $YaraKioskDataDirectory == ""
    MessageBox MB_ICONSTOP "Choose a data directory."
    Abort
  ${EndIf}
FunctionEnd

!macro NSIS_HOOK_PREINSTALL
  Call YaraKioskResolveDataDirectory

  ${IfNot} ${FileExists} "$YaraKioskDataDirectory"
    ClearErrors
    CreateDirectory "$YaraKioskDataDirectory"
    ${If} ${Errors}
      MessageBox MB_ICONSTOP "Unable to create the data directory:$\r$\n$YaraKioskDataDirectory"
      Abort
    ${EndIf}

    ; A newly created directory must be writable by users other than the
    ; administrator who ran the installer. Leave existing ACLs untouched.
    ExecWait 'icacls.exe "$YaraKioskDataDirectory" /grant *S-1-5-32-545:(OI)(CI)M' $0
    ${If} $0 != 0
      MessageBox MB_ICONSTOP "Unable to grant users access to the data directory:$\r$\n$YaraKioskDataDirectory"
      Abort
    ${EndIf}
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ClearErrors
  WriteRegStr HKLM "Software\YaraKiosk" "DataDirectory" "$YaraKioskDataDirectory"
  ${If} ${Errors}
    MessageBox MB_ICONSTOP "Unable to save the data directory setting."
    Abort
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $DeleteAppDataCheckboxState = 1
  ${AndIf} $UpdateMode <> 1
    DeleteRegKey HKLM "Software\YaraKiosk"
    DeleteRegKey HKCU "Software\YaraKiosk"
  ${EndIf}
!macroend
