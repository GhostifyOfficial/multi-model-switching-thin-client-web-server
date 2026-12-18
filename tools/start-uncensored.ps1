$py = 'C:\Users\ghost\AppData\Local\Python\pythoncore-3.15-64\python.exe'
Set-Content -Path D:\Gemma\components.txt -Value "model" -NoNewline
if (-not (Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*voice_gateway.py*' })) {
  Start-Process cmd -ArgumentList '/c', "$py -u D:\Gemma\voice_gateway.py >> D:\Gemma\tools\gateway.log 2>&1" -WindowStyle Hidden
  for ($i=0; $i -lt 25; $i++) { Start-Sleep 1; try { Invoke-WebRequest http://127.0.0.1:9932/ -UseBasicParsing -TimeoutSec 2 | Out-Null; break } catch {} }
}
$k = (Get-Content D:\Gemma\api-key.txt -Raw).Trim()
Invoke-RestMethod http://127.0.0.1:9932/engine -Method Post -Headers @{ Authorization = "Bearer $k" } -ContentType 'application/json' -Body '{"engine":"uncensored"}' | Out-Null
