$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$code = @'
using System;
using System.IO;
using System.Linq;
using System.Globalization;
using System.Collections.Generic;
public static class Ver {
  static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
  static bool P(string s, out double d) { return double.TryParse(s, NumberStyles.Float, Inv, out d) && !double.IsNaN(d) && !double.IsInfinity(d); }
  static string Key(IEnumerable<double> v) { return string.Join(",", v.Select(x => x.ToString("R", Inv)).ToArray()); }
  static void Add(IDictionary<string,long> d, string k) { long v; d.TryGetValue(k, out v); d[k] = v + 1; }
  public static double[] Min, Max, Sum; public static int[] Distinct; public static long Rows;
  public static void Run(string raw, string proc, string[] orig, string[] names) {
    var rh = File.ReadLines(raw).First().Split(',').Select(x => x.Trim()).ToList();
    var lines = File.ReadLines(proc).Skip(1);
    int n = names.Length, p = n - 1;
    var map = orig.Select(o => rh.IndexOf(o)).ToArray(); if (map.Any(i => i < 0)) throw new Exception("column not in source");
    var head = File.ReadLines(proc).First().Split(','); Console.WriteLine("header matches dictionary: " + head.SequenceEqual(names));
    var ix = new Dictionary<string,int>(); for (int i = 0; i < n; i++) ix[names[i]] = i;
    Min = Enumerable.Repeat(double.MaxValue, p).ToArray(); Max = Enumerable.Repeat(double.MinValue, p).ToArray(); Sum = new double[p];
    var sets = Enumerable.Range(0, p).Select(i => new HashSet<double>()).ToArray();
    var data = new Dictionary<string,string>(); var noPort = new Dictionary<string,HashSet<string>>(); var noPortN = new Dictionary<string,int>();
    long badShape = 0, badVal = 0, dup = 0; var labels = new SortedDictionary<string,long>(); var chk = new SortedDictionary<string,long>();
    var v = new double[p];
    foreach (var line in lines) {
      var f = line.Split(','); Rows++;
      if (f.Length != n) { badShape++; continue; }
      for (int i = 0; i < p; i++) { if (!P(f[i], out v[i])) badVal++; if (v[i] < Min[i]) Min[i] = v[i]; if (v[i] > Max[i]) Max[i] = v[i]; Sum[i] += v[i]; sets[i].Add(v[i]); }
      Add(labels, f[p]);
      var k = Key(v); if (data.ContainsKey(k)) dup++; else data[k] = f[p];
      var k2 = Key(v.Skip(2)); HashSet<string> hs; if (!noPort.TryGetValue(k2, out hs)) { hs = new HashSet<string>(); noPort[k2] = hs; noPortN[k2] = 0; } hs.Add(f[p]); noPortN[k2]++;
      Func<string,double> V = c => v[ix[c]];
      Action<string,bool> C = (name, fail) => { if (!chk.ContainsKey(name)) chk[name] = 0; if (fail) chk[name]++; };
      Func<double,double,bool> ne = (a, b) => Math.Abs(a - b) > 1e-3 + 1e-6 * Math.Max(Math.Abs(a), Math.Abs(b));
      double dur = V("flow_duration"), fp = V("total_fwd_packets"), bp = V("total_bwd_packets"), fb = V("total_fwd_packet_length"), bb = V("total_bwd_packet_length");
      C("01 port outside 0-65535", V("source_port") < 0 || V("source_port") > 65535 || V("destination_port") < 0 || V("destination_port") > 65535);
      C("02 protocol not 6/17", V("protocol") != 6 && V("protocol") != 17);
      C("03 negative value (excluding init_win)", Enumerable.Range(0, p).Any(i => v[i] < 0 && !names[i].StartsWith("init_win")));
      C("04 duration <= 0", dur <= 0);
      C("05 total packets = 0", fp + bp == 0);
      foreach (var s in new[]{"fwd_packet_length","bwd_packet_length","flow_iat","fwd_iat","bwd_iat","active","idle","packet_length"})
        C("06 min<=mean<=max broken: " + s, V(s+"_min") > V(s+"_mean") + 1e-3 || V(s+"_mean") > V(s+"_max") + 1e-3);
      C("07 fwd bytes != mean*packets", ne(fb, V("fwd_packet_length_mean") * fp));
      C("08 bwd bytes != mean*packets", ne(bb, V("bwd_packet_length_mean") * bp));
      C("09 bytes/s != bytes/duration", ne(V("flow_bytes_per_s"), (fb + bb) / dur * 1e6));
      C("10 packets/s != packets/duration", ne(V("flow_packets_per_s"), (fp + bp) / dur * 1e6));
      C("11 variance != std^2", ne(V("packet_length_variance"), Math.Pow(V("packet_length_std"), 2)));
      C("12 fwd IAT total > duration", V("fwd_iat_total") > dur + 1);
      C("13 bwd IAT total > duration", V("bwd_iat_total") > dur + 1);
      C("14 flow IAT max > duration", V("flow_iat_max") > dur + 1);
      C("15 fwd data packets > fwd packets", V("fwd_act_data_packets") > fp);
      C("16 flags not 0/1", new[]{"fwd_psh_flags","fin_flag_count","psh_flag_count","ack_flag_count","urg_flag_count"}.Any(c => V(c) != 0 && V(c) != 1));
      C("17 fwd header < 8 bytes per packet", V("fwd_header_length") < 8 * fp);
      C("18 bwd header < 8 bytes per packet", V("bwd_header_length") < 8 * bp);
      C("19 min segment size < 8", V("fwd_min_segment_size") < 8);
      C("20 packet payload > 1460", V("packet_length_max") > 1460);
    }
    Distinct = sets.Select(s => s.Count).ToArray();
    Console.WriteLine("rows=" + Rows + " badShape=" + badShape + " badValues=" + badVal + " duplicateFeatureRows=" + dup);
    Console.WriteLine("labels: " + string.Join("; ", labels.Select(x => x.Key + "=" + x.Value).ToArray()));
    foreach (var x in chk) Console.WriteLine("  " + x.Key + " : " + x.Value);
    long g = 0, gr = 0, extra = 0; foreach (var x in noPort) { extra += noPortN[x.Key] - 1; if (x.Value.Count > 1) { g++; gr += noPortN[x.Key]; } }
    Console.WriteLine("without ports: redundantRows=" + extra + " conflictGroups=" + g + " rowsInThem=" + gr);

    // trace back to the source file
    var found = new HashSet<string>(); long srcRows = 0, srcMatch = 0, unparsable = 0; var srcLabels = new Dictionary<string,HashSet<string>>();
    foreach (var line in File.ReadLines(raw).Skip(1)) {
      srcRows++; var f = line.Split(','); var w = new double[p]; bool ok = f.Length == rh.Count;
      for (int i = 0; ok && i < p; i++) ok = P(f[map[i]], out w[i]);
      if (!ok) { unparsable++; continue; }
      var k = Key(w); string lab; if (!data.TryGetValue(k, out lab)) continue;
      HashSet<string> s; if (!srcLabels.TryGetValue(k, out s)) { s = new HashSet<string>(); srcLabels[k] = s; } s.Add(f[map[p]]);
      srcMatch++; found.Add(k);
    }
    long noSrc = data.Keys.Count(k => !found.Contains(k));
    long wrong = data.Count(x => srcLabels.ContainsKey(x.Key) && !srcLabels[x.Key].Contains(x.Value));
    long amb = srcLabels.Values.Count(s => s.Count > 1);
    Console.WriteLine("source rows=" + srcRows + " unparsable=" + unparsable + " sourceRowsMatchingOutput=" + srcMatch);
    Console.WriteLine("output rows with no source row=" + noSrc + " label differs from source=" + wrong + " keys with >1 source label=" + amb);
  }
}
'@
Add-Type -TypeDefinition $code -ReferencedAssemblies System.Core
$dict = Import-Csv -LiteralPath "$root\processed\data_dictionary.csv" -Encoding UTF8
[Ver]::Run("$root\8 Android Malware Detection\Android_Malware.csv", "$root\processed\android_malware.csv", [string[]]$dict.original_name, [string[]]$dict.column)
$inv = [Globalization.CultureInfo]::InvariantCulture; $bad = 0
for ($i = 0; $i -lt $dict.Count - 1; $i++) {
  $d = $dict[$i]
  if ($d.min -ne [Ver]::Min[$i].ToString('0.######', $inv) -or $d.max -ne [Ver]::Max[$i].ToString('0.######', $inv) -or
      $d.mean -ne ([Ver]::Sum[$i] / [Ver]::Rows).ToString('0.####', $inv) -or [int]$d.distinct_values -ne [Ver]::Distinct[$i]) { $bad++; "dictionary mismatch: $($d.column)" }
}
"dictionary columns checked=$($dict.Count - 1) mismatches=$bad"
$eda = [IO.File]::ReadAllText("$root\eda\eda_data.json")
"eda rows matches: $($eda.StartsWith('{"rows":' + [Ver]::Rows + ','))"
Get-ChildItem -LiteralPath "$root\processed","$root\eda" | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize | Out-String
