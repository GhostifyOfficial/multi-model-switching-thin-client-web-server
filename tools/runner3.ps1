# Gemma job runner 3. Single instance, runs each job in its own process, never dies from a job.
$q = 'D:\Gemma\q2'
$m = New-Object System.Threading.Mutex($false, 'Local\GemmaJobRunner')
if (-not $m.WaitOne(0)) { exit }          # already running
New-Item -ItemType Directory -Force $q | Out-Null
$cnt = "$q\counter.txt"
$n = 100; if (Test-Path $cnt) { $n = [int](Get-Content $cnt -Raw) }
"idle $n $(Get-Date -f s)" | Set-Content "$q\status.txt"
while ($true) {
  try {
    (Get-Date -f s) | Set-Content "$q\heartbeat.txt"
    $j = "$q\job.bat"
    if (Test-Path $j) {
      $s1 = (Get-Item $j).Length; Start-Sleep 2           # wait until the file is fully written
      if ((Test-Path $j) -and (Get-Item $j).Length -eq $s1) {
        $n++; Set-Content $cnt $n
        Move-Item -Force $j "$q\running.bat"
        "running $n $(Get-Date -f s)" | Set-Content "$q\status.txt"
        $p = Start-Process cmd -ArgumentList "/c $q\running.bat > $q\job-$n.log 2>&1" -WindowStyle Hidden -PassThru
        if (-not $p.WaitForExit(7200000)) { taskkill /T /F /PID $p.Id | Out-Null; 'TIMEOUT after 2h' | Add-Content "$q\job-$n.log" }
        Remove-Item -Force "$q\running.bat" -ErrorAction SilentlyContinue
        "idle $n $(Get-Date -f s)" | Set-Content "$q\status.txt"
      }
    }
  } catch { "$(Get-Date -f s) $_" | Add-Content "$q\runner-errors.log" }
  Start-Sleep 3
}
