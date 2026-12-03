# Builds processed\ (standard CSV + data dictionary) from Android_Malware_clean.csv. Input is only read.
$ErrorActionPreference = 'Stop'
$in   = "$PSScriptRoot\8 Android Malware Detection\Android_Malware_clean.csv"
$dir  = "$PSScriptRoot\processed"
$out  = "$dir\android_malware.csv"
if (Test-Path -LiteralPath $out) { throw "Output already exists: $out" }
[void](New-Item -ItemType Directory -Force $dir)

$code = @'
using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Globalization;
using System.Collections.Generic;
public class ColStat {
  public bool IsInt = true; public double Min = double.MaxValue, Max = double.MinValue, Sum; public long Zero, Neg;
  public HashSet<string> Distinct = new HashSet<string>();
}
public static class Std {
  static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
  public static ColStat[] Stats; public static long Rows; public static SortedDictionary<string,long> Labels = new SortedDictionary<string,long>();
  public static void Run(string inPath, string outPath, string[] oldNames, string[] newNames) {
    int n = oldNames.Length;
    Stats = Enumerable.Range(0, n - 1).Select(i => new ColStat()).ToArray();
    string line;
    using (var r = new StreamReader(inPath)) {
      if (!r.ReadLine().Split(',').SequenceEqual(oldNames)) throw new Exception("header does not match columns_spec.txt");
      while ((line = r.ReadLine()) != null) {
        var f = line.Split(','); Rows++;
        for (int i = 0; i < n - 1; i++) {
          double d = double.Parse(f[i], NumberStyles.Float, Inv); var s = Stats[i];
          if (d != Math.Floor(d)) s.IsInt = false;
          if (d < s.Min) s.Min = d; if (d > s.Max) s.Max = d; s.Sum += d; if (d == 0) s.Zero++; if (d < 0) s.Neg++;
          s.Distinct.Add(d.ToString("R", Inv));
        }
        long c; Labels.TryGetValue(f[n - 1], out c); Labels[f[n - 1]] = c + 1;
      }
    }
    using (var r = new StreamReader(inPath))
    using (var w = new StreamWriter(new FileStream(outPath, FileMode.CreateNew), new UTF8Encoding(false))) {
      w.NewLine = "\r\n"; r.ReadLine(); w.WriteLine(string.Join(",", newNames));
      while ((line = r.ReadLine()) != null) {
        var f = line.Split(',');
        for (int i = 0; i < n - 1; i++) if (Stats[i].IsInt) f[i] = decimal.Parse(f[i], NumberStyles.Float, Inv).ToString("0", Inv);
        w.WriteLine(string.Join(",", f));
      }
    }
  }
  // compares the written file with the input value by value
  public static string Verify(string inPath, string outPath) {
    long rows = 0, diff = 0; string a, b;
    using (var x = new StreamReader(inPath)) using (var y = new StreamReader(outPath)) {
      x.ReadLine(); y.ReadLine();
      while (true) {
        a = x.ReadLine(); b = y.ReadLine(); if (a == null || b == null) break; rows++;
        var f = a.Split(','); var g = b.Split(',');
        if (f.Length != g.Length || f[f.Length-1] != g[g.Length-1]) { diff++; continue; }
        for (int i = 0; i < f.Length - 1; i++) if (double.Parse(f[i], NumberStyles.Float, Inv) != double.Parse(g[i], NumberStyles.Float, Inv)) diff++;
      }
      if (a != null || b != null) diff++;
    }
    return "VERIFY rows=" + rows + " differences=" + diff;
  }
}
'@
Add-Type -TypeDefinition $code -ReferencedAssemblies System.Core

$spec = Get-Content -LiteralPath "$PSScriptRoot\columns_spec.txt" -Encoding UTF8 | Where-Object { $_ } | ForEach-Object {
  $p = $_.Split('|'); [pscustomobject]@{ Old = $p[0]; New = $p[1]; Unit = $p[2]; Text = $p[3] } }
[Std]::Run($in, $out, [string[]]$spec.Old, [string[]]$spec.New)

$inv = [Globalization.CultureInfo]::InvariantCulture
$i = 0
$dict = foreach ($c in $spec) {
  if ($c.New -eq 'label') {
    $type = 'category'; $min = ''; $max = ''; $mean = ''; $zero = ''; $neg = ''; $distinct = [Std]::Labels.Count
  } else {
    $s = [Std]::Stats[$i]
    $type = if ($s.IsInt) { 'integer' } else { 'float' }
    $min = $s.Min.ToString('0.######', $inv); $max = $s.Max.ToString('0.######', $inv)
    $mean = ($s.Sum / [Std]::Rows).ToString('0.####', $inv)
    $zero = (100.0 * $s.Zero / [Std]::Rows).ToString('0.0', $inv); $neg = $s.Neg; $distinct = $s.Distinct.Count
  }
  $i++
  [pscustomobject]@{ no = $i; column = $c.New; original_name = $c.Old; type = $type; unit = $c.Unit; description_th = $c.Text
    min = $min; max = $max; mean = $mean; zero_percent = $zero; negative_count = $neg; distinct_values = $distinct }
}
# BOM so that Excel shows Thai text correctly
$dict | Export-Csv -LiteralPath "$dir\data_dictionary.csv" -NoTypeInformation -Encoding UTF8

$md = New-Object Collections.Generic.List[string]
Get-Content -LiteralPath "$PSScriptRoot\dictionary_header.md" -Encoding UTF8 | ForEach-Object { $md.Add($_) }
$md.Add(''); $md.Add("## Label ($([Std]::Rows.ToString('N0', $inv)) rows)"); $md.Add('| label | rows | % |'); $md.Add('|---|---|---|')
foreach ($k in [Std]::Labels.Keys) { $v = [Std]::Labels[$k]; $md.Add("| $k | $($v.ToString('N0', $inv)) | $((100.0 * $v / [Std]::Rows).ToString('0.0', $inv)) |") }
$md.Add(''); $md.Add("## Columns ($($spec.Count))")
$md.Add('| # | column | original | type | unit | description | min | max |'); $md.Add('|---|---|---|---|---|---|---|---|')
foreach ($d in $dict) { $md.Add("| $($d.no) | ``$($d.column)`` | $($d.original_name) | $($d.type) | $($d.unit) | $($d.description_th) | $($d.min) | $($d.max) |") }
[IO.File]::WriteAllLines("$dir\data_dictionary.md", $md, (New-Object Text.UTF8Encoding($false)))

[Std]::Verify($in, $out)
"columns=$($spec.Count) integer=$(@($dict | Where-Object type -eq 'integer').Count) float=$(@($dict | Where-Object type -eq 'float').Count)"
$dict | Where-Object { $_.column -match 'flag|protocol|port|init_win|down_up|segment|header|duration' } | Format-Table column,type,min,max,distinct_values -AutoSize | Out-String -Width 160
Get-ChildItem $dir | Select-Object Name, Length | Format-Table -AutoSize | Out-String
