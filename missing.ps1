# Handles the hidden missing value (-1) for scale-sensitive models. Run after standardize.ps1.
$ErrorActionPreference = 'Stop'
$dir = "$PSScriptRoot\processed"
$in  = "$dir\android_malware.csv"
$out = "$dir\android_malware_model.csv"
if (Test-Path -LiteralPath $out) { throw "Output already exists: $out" }
$utf8 = New-Object Text.UTF8Encoding($false)
$r = New-Object IO.StreamReader($in)
$w = New-Object IO.StreamWriter($out, $false, $utf8); $w.NewLine = "`r`n"
$head = $r.ReadLine().Split(',')
$a = [array]::IndexOf($head, 'init_win_bytes_fwd'); $b = [array]::IndexOf($head, 'init_win_bytes_bwd'); $last = $head.Count - 1
if ($a -lt 0 -or $b -lt 0) { throw 'init_win columns not found' }
$w.WriteLine((($head[0..($last-1)] + 'has_bwd_window' + $head[$last]) -join ','))
$rows = 0; $na = 0; $nb = 0; $has = 0
while ($null -ne ($line = $r.ReadLine())) {
  $f = $line.Split(',')
  $flag = '1'
  if ($f[$b] -eq '-1') { $f[$b] = '0'; $flag = '0'; $nb++ } else { $has++ }
  if ($f[$a] -eq '-1') { $f[$a] = '0'; $na++ }
  $label = $f[$last]; $f[$last] = $flag
  $w.WriteLine([string]::Join(',', $f) + ',' + $label); $rows++
}
$r.Close(); $w.Close()
"rows=$rows replaced_fwd=$na replaced_bwd=$nb has_bwd_window=1: $has"

# data dictionary for this file
$text = Get-Content -LiteralPath "$PSScriptRoot\missing_text.txt" -Encoding UTF8
$new = @{}; $text[0..2] | ForEach-Object { $p = $_.Split('|'); $new[$p[0]] = $p[1] }
$dict = @(Import-Csv -LiteralPath "$dir\data_dictionary.csv" -Encoding UTF8)
$inv = [Globalization.CultureInfo]::InvariantCulture
# statistics of the three affected columns, measured on the written file
$stat = @{}; foreach ($k in $new.Keys) { $stat[$k] = @{ min = [double]::MaxValue; max = [double]::MinValue; sum = 0.0; zero = 0; neg = 0; set = New-Object 'Collections.Generic.HashSet[double]' } }
$r = New-Object IO.StreamReader($out); $h2 = $r.ReadLine().Split(',')
$pos = @{}; foreach ($k in $new.Keys) { $pos[$k] = [array]::IndexOf($h2, $k) }
$keys = @($new.Keys)
while ($null -ne ($line = $r.ReadLine())) {
  $f = $line.Split(',')
  foreach ($k in $keys) { $v = [double]$f[$pos[$k]]; $s = $stat[$k]; if ($v -lt $s.min) { $s.min = $v }; if ($v -gt $s.max) { $s.max = $v }; $s.sum += $v; if ($v -eq 0) { $s.zero++ }; if ($v -lt 0) { $s.neg++ }; [void]$s.set.Add($v) }
}
$r.Close()
$byName = @{}; $dict | ForEach-Object { $byName[$_.column] = $_ }
$byName['has_bwd_window'] = [pscustomobject]@{ no = 0; column = 'has_bwd_window'; original_name = ''; type = 'integer'; unit = '0/1'; description_th = ''; min = ''; max = ''; mean = ''; zero_percent = ''; negative_count = ''; distinct_values = '' }
$i = 0
$table = foreach ($name in $h2) {
  $d = $byName[$name]; $i++; $d.no = $i
  if ($new.ContainsKey($name)) { $s = $stat[$name]; $d.description_th = $new[$name]
    $d.min = $s.min.ToString('0.######', $inv); $d.max = $s.max.ToString('0.######', $inv); $d.mean = ($s.sum / $rows).ToString('0.####', $inv)
    $d.zero_percent = (100.0 * $s.zero / $rows).ToString('0.0', $inv); $d.negative_count = $s.neg; $d.distinct_values = $s.set.Count }
  $d
}
$table | Export-Csv -LiteralPath "$dir\data_dictionary_model.csv" -NoTypeInformation -Encoding UTF8
$md = [IO.File]::ReadAllText("$dir\data_dictionary.md", $utf8)
$section = ($text[3..($text.Count-1)] -join "`r`n")
[IO.File]::WriteAllText("$dir\data_dictionary.md", $md + $section + "`r`n", $utf8)
"dictionary columns=$($table.Count)"
$table | Where-Object { $new.ContainsKey($_.column) } | Format-Table column, min, max, zero_percent, negative_count -AutoSize | Out-String

# row-by-row check against the input
$x = New-Object IO.StreamReader($in); $y = New-Object IO.StreamReader($out); [void]$x.ReadLine(); [void]$y.ReadLine(); $diff = 0; $n = 0
while ($null -ne ($p = $x.ReadLine())) {
  $q = $y.ReadLine().Split(','); $f = $p.Split(','); $n++
  $flag = if ($f[$b] -eq '-1') { '0' } else { '1' }
  if ($f[$a] -eq '-1') { $f[$a] = '0' }; if ($f[$b] -eq '-1') { $f[$b] = '0' }
  $exp = ($f[0..($last-1)] -join ',') + ",$flag," + $f[$last]
  if ($exp -cne ($q -join ',')) { $diff++ }
}
$extra = $y.ReadLine(); $x.Close(); $y.Close()
"VERIFY rows=$n differences=$diff extraRows=$($null -ne $extra)"
