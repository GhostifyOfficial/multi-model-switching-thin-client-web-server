' Runs at logon (Startup folder): starts only the phone page server, hidden.
' The model, speech recognizer and voice start when the chat page is opened.
CreateObject("WScript.Shell").Run "cmd /c ""C:\Users\ghost\AppData\Local\Python\pythoncore-3.15-64\python.exe -u D:\Gemma\voice_gateway.py >> D:\Gemma\tools\gateway.log 2>&1""", 0, False
