' RIS Bastion Login - silent launcher (relocatable)
' NOTE: keep this file ASCII-only. WSH parses .vbs as system ANSI (GBK),
'       so UTF-8 source containing CJK text raises 800A0408 Invalid character.
Option Explicit

Dim sh, fso, here, exePath, script, pyw
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")

here = fso.GetParentFolderName(WScript.ScriptFullName)
exePath = here & "\BastionLogin.exe"

If fso.FileExists(exePath) Then
    sh.CurrentDirectory = here
    sh.Run """" & exePath & """", 1, False
    WScript.Quit 0
End If

script = here & "\bastion_login.py"

Function WhereExe(name)
    Dim exec, line
    WhereExe = ""
    On Error Resume Next
    Set exec = sh.Exec("cmd /c where " & name)
    If Err.Number = 0 Then
        Do While Not exec.StdOut.AtEndOfStream
            line = Trim(exec.StdOut.ReadLine())
            If Len(line) > 0 And fso.FileExists(line) Then
                WhereExe = line
                Exit Do
            End If
        Loop
    End If
    On Error GoTo 0
End Function

Function ScanPython(root)
    Dim folder
    ScanPython = ""
    If Not fso.FolderExists(root) Then Exit Function
    For Each folder In fso.GetFolder(root).SubFolders
        If fso.FileExists(folder.Path & "\pythonw.exe") Then
            ScanPython = folder.Path & "\pythonw.exe"
            Exit Function
        End If
    Next
End Function

Function FindPythonw()
    Dim found, localApp
    If fso.FileExists("C:\Windows\pyw.exe") Then
        FindPythonw = "C:\Windows\pyw.exe"
        Exit Function
    End If
    found = WhereExe("pyw")
    If Len(found) > 0 Then
        FindPythonw = found
        Exit Function
    End If
    localApp = sh.ExpandEnvironmentStrings("%LOCALAPPDATA%")
    found = ScanPython(localApp & "\Programs\Python")
    If Len(found) > 0 Then
        FindPythonw = found
        Exit Function
    End If
    found = WhereExe("pythonw")
    If Len(found) > 0 Then
        FindPythonw = found
        Exit Function
    End If
    FindPythonw = ""
End Function

If Not fso.FileExists(script) Then
    MsgBox "bastion_login.py not found:" & vbCrLf & script, 16, "Bastion Login"
    WScript.Quit 1
End If

pyw = FindPythonw()
If Len(pyw) = 0 Then
    MsgBox "pythonw.exe not found. Install Python or add it to PATH.", 16, "Bastion Login"
    WScript.Quit 1
End If

sh.CurrentDirectory = here
sh.Run """" & pyw & """ """ & script & """", 0, False
