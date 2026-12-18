' Desktop shortcut target: starts the AI package with no windows.
' Runs the gateway hidden if it is not already running, then asks it to start the model, speech recognizer and voice.
CreateObject("WScript.Shell").Run "powershell -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File D:\Gemma\tools\start-ai.ps1", 0, False
