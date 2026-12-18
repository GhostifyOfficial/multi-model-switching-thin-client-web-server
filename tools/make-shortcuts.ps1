$ws = New-Object -ComObject WScript.Shell
$desk = [Environment]::GetFolderPath('Desktop')
function mk($name, $vbs) {
  $s = $ws.CreateShortcut((Join-Path $desk $name))
  $s.TargetPath = 'C:\Windows\System32\wscript.exe'
  $s.Arguments = '"D:\Gemma\' + $vbs + '"'
  $s.WorkingDirectory = 'D:\Gemma'
  $s.IconLocation = 'D:\Gemma\web\ai.ico,0'
  $s.Save()
}
mk 'Qwen4.lnk' 'start-stock.vbs'
mk 'Qwen4 Uncensored.lnk' 'start-uncensored.vbs'
foreach ($n in 'Qwen4 Uncensored Fast.lnk','Qwen4 Stock Fast.lnk','Qwen4 Fast.lnk') { Remove-Item (Join-Path $desk $n) -ErrorAction SilentlyContinue }
'shortcuts written'
