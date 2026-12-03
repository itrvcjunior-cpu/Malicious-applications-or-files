# Exploratory analysis. Reads processed\android_malware.csv and the original CSV (for dates only); writes into eda\.
$ErrorActionPreference = 'Stop'
$data = "$PSScriptRoot\processed\android_malware.csv"
$raw  = "$PSScriptRoot\8 Android Malware Detection\Android_Malware.csv"
$dir  = "$PSScriptRoot\eda"
[void](New-Item -ItemType Directory -Force $dir)
$code = @'
using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Globalization;
using System.Collections.Generic;
public static class Eda {
  static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
  static string N(double d) { return double.IsNaN(d) || double.IsInfinity(d) ? "null" : d.ToString("G6", Inv); }
  static string S(string s) { return "\"" + s + "\""; }
  static string A(IEnumerable<string> x) { return "[" + string.Join(",", x.ToArray()) + "]"; }
  static double Q(double[] s, double p) { double h = (s.Length - 1) * p; int l = (int)Math.Floor(h); return l + 1 < s.Length ? s[l] + (h - l) * (s[l+1] - s[l]) : s[l]; }
  static double[] Ranks(double[] x) {
    int n = x.Length; var k = (double[])x.Clone(); var o = Enumerable.Range(0, n).ToArray(); Array.Sort(k, o); var r = new double[n];
    for (int i = 0; i < n; ) { int j = i; while (j + 1 < n && k[j+1] == k[i]) j++; for (int t = i; t <= j; t++) r[o[t]] = (i + j) / 2.0; i = j + 1; }
    double m = r.Average(), ss = 0; for (int i = 0; i < n; i++) { r[i] -= m; ss += r[i] * r[i]; }
    ss = Math.Sqrt(ss); if (ss > 0) for (int i = 0; i < n; i++) r[i] /= ss; return r;
  }
  public static string Run(string data, string raw, string dir) {
    var lines = File.ReadLines(data).GetEnumerator(); lines.MoveNext();
    var name = lines.Current.Split(','); int p = name.Length - 1;
    var rowsL = new List<double[]>(); var labL = new List<string>();
    while (lines.MoveNext()) { var f = lines.Current.Split(','); var v = new double[p]; for (int i = 0; i < p; i++) v[i] = double.Parse(f[i], NumberStyles.Float, Inv); rowsL.Add(v); labL.Add(f[p]); }
    int n = rowsL.Count;
    var classes = new[]{"Android_Adware","Android_Scareware","Android_SMS_Malware","Benign"}; int K = classes.Length;
    var y = labL.Select(l => Array.IndexOf(classes, l)).ToArray(); if (y.Any(c => c < 0)) throw new Exception("unknown label");
    var cnt = new int[K]; foreach (var c in y) cnt[c]++;
    var col = new double[p][]; for (int j = 0; j < p; j++) { col[j] = new double[n]; for (int i = 0; i < n; i++) col[j][i] = rowsL[i][j]; }
    rowsL = null;
    double hy = 0; foreach (var c in cnt) { double q = (double)c / n; hy -= q * Math.Log(q); }

    var feats = new List<string>(); var sum = new StringBuilder("feature,class,rows,min,q1,median,q3,max,mean,p5,p95\n"); var outl = new StringBuilder("feature,lower_fence,upper_fence,outliers,outlier_percent,pct_Adware,pct_Scareware,pct_SMS,pct_Benign,p99,p999,max,skewness\n");
    var rank = new double[p][];
    for (int j = 0; j < p; j++) {
      var s = (double[])col[j].Clone(); Array.Sort(s);
      double q1 = Q(s, .25), q3 = Q(s, .75), iqr = q3 - q1, lo = q1 - 1.5 * iqr, hi = q3 + 1.5 * iqr;
      var oc = new int[K]; int ot = 0; for (int i = 0; i < n; i++) if (col[j][i] < lo || col[j][i] > hi) { ot++; oc[y[i]]++; }
      double mean = col[j].Average(), m2 = 0, m3 = 0; foreach (var x in col[j]) { double d = x - mean; m2 += d * d; m3 += d * d * d; } m2 /= n; m3 /= n; double skew = m2 > 0 ? m3 / Math.Pow(m2, 1.5) : 0;
      // mutual information with the label, quantile bins (ties share a bin)
      var edges = Enumerable.Range(1, 31).Select(t => Q(s, t / 32.0)).Distinct().ToArray();
      var joint = new double[edges.Length * 2 + 1, K];
      for (int i = 0; i < n; i++) { int b = Array.BinarySearch(edges, col[j][i]); b = b >= 0 ? 2 * b + 1 : 2 * (~b); joint[b, y[i]]++; }
      double mi = 0; for (int b = 0; b < joint.GetLength(0); b++) { double pb = 0; for (int c = 0; c < K; c++) pb += joint[b,c]; for (int c = 0; c < K; c++) if (joint[b,c] > 0) mi += joint[b,c] / n * Math.Log(joint[b,c] * n / (pb * cnt[c])); }
      var box = new List<string>();
      for (int c = -1; c < K; c++) {
        double[] z = c < 0 ? s : Enumerable.Range(0, n).Where(i => y[i] == c).Select(i => col[j][i]).ToArray(); if (c >= 0) Array.Sort(z);
        var st = new[]{ z[0], Q(z,.25), Q(z,.5), Q(z,.75), z[z.Length-1], z.Average(), Q(z,.05), Q(z,.95) };
        sum.Append(name[j] + "," + (c < 0 ? "ALL" : classes[c]) + "," + z.Length + "," + string.Join(",", st.Select(x => x.ToString("G8", Inv)).ToArray()) + "\n");
        if (c >= 0) box.Add(A(new[]{ N(st[6]), N(st[1]), N(st[2]), N(st[3]), N(st[7]) }));
      }
      var pc = Enumerable.Range(0, K).Select(c => 100.0 * oc[c] / cnt[c]).ToArray();
      outl.Append(string.Join(",", new[]{ name[j], N(lo), N(hi), ot.ToString(), N(100.0*ot/n), N(pc[0]), N(pc[1]), N(pc[2]), N(pc[3]), N(Q(s,.99)), N(Q(s,.999)), N(s[n-1]), N(skew) }) + "\n");
      feats.Add("{\"name\":" + S(name[j]) + ",\"mi\":" + N(mi / hy * 100) + ",\"outPct\":" + N(100.0*ot/n) + ",\"outClass\":" + A(pc.Select(N)) + ",\"iqr\":" + N(iqr) + ",\"median\":" + N(Q(s,.5)) + ",\"p99\":" + N(Q(s,.99)) + ",\"max\":" + N(s[n-1]) + ",\"skew\":" + N(skew) + ",\"box\":" + A(box) + "}");
      rank[j] = Ranks(col[j]);
    }
    var corr = new double[p,p];
    for (int a = 0; a < p; a++) for (int b = a; b < p; b++) { double t = 0; var u = rank[a]; var w = rank[b]; for (int i = 0; i < n; i++) t += u[i] * w[i]; corr[a,b] = corr[b,a] = t; }
    var cs = new StringBuilder("feature," + string.Join(",", name.Take(p).ToArray()) + "\n");
    for (int a = 0; a < p; a++) cs.Append(name[a] + "," + string.Join(",", Enumerable.Range(0, p).Select(b => corr[a,b].ToString("F4", Inv)).ToArray()) + "\n");

    // class mix of protocol and of destination port
    Func<int, int, string> mix = (j, top) => A(Enumerable.Range(0, n).GroupBy(i => col[j][i]).OrderByDescending(g => g.Count()).Take(top).Select(g => { var m = new int[K]; foreach (var i in g) m[y[i]]++; return "{\"value\":" + N(g.Key) + ",\"counts\":" + A(m.Select(x => x.ToString())) + "}"; }));

    // rows per day and class, from the original file (dates are not in the processed file)
    var days = new SortedDictionary<string,int[]>();
    foreach (var line in File.ReadLines(raw).Skip(1)) {
      var f = line.Split(','); DateTime t; int c = Array.IndexOf(classes, f[f.Length-1]);
      if (f.Length < 8 || c < 0 || !DateTime.TryParseExact(f[7], "dd/MM/yyyy HH:mm:ss", Inv, DateTimeStyles.None, out t)) continue;
      var k = t.ToString("yyyy-MM-dd", Inv); if (!days.ContainsKey(k)) days[k] = new int[K]; days[k][c]++;
    }
    File.WriteAllText(dir + "\\feature_summary.csv", sum.ToString());
    File.WriteAllText(dir + "\\outliers_iqr.csv", outl.ToString());
    File.WriteAllText(dir + "\\correlation_spearman.csv", cs.ToString());
    var high = new List<Tuple<string,string,double>>(); for (int a = 0; a < p; a++) for (int b = a+1; b < p; b++) if (Math.Abs(corr[a,b]) >= 0.95) high.Add(Tuple.Create(name[a], name[b], corr[a,b]));
    return "{\"rows\":" + n + ",\"classes\":" + A(classes.Select(S)) + ",\"counts\":" + A(cnt.Select(x => x.ToString())) +
      ",\"features\":" + A(feats) + ",\"corr\":" + A(Enumerable.Range(0, p).Select(a => A(Enumerable.Range(0, p).Select(b => corr[a,b].ToString("F3", Inv))))) +
      ",\"high\":" + A(high.OrderByDescending(h => Math.Abs(h.Item3)).Select(h => "[" + S(h.Item1) + "," + S(h.Item2) + "," + N(h.Item3) + "]")) +
      ",\"protocol\":" + mix(Array.IndexOf(name, "protocol"), 2) + ",\"ports\":" + mix(Array.IndexOf(name, "destination_port"), 8) +
      ",\"days\":" + A(days.Select(d => "{\"day\":" + S(d.Key) + ",\"counts\":" + A(d.Value.Select(x => x.ToString())) + "}")) + "}";
  }
}
'@
Add-Type -TypeDefinition $code -ReferencedAssemblies System.Core
$json = [Eda]::Run($data, $raw, $dir)
[IO.File]::WriteAllText("$dir\eda_data.json", $json)
Add-Type -AssemblyName System.Web.Extensions
$ser = New-Object Web.Script.Serialization.JavaScriptSerializer; $ser.MaxJsonLength = 50000000
$d = $ser.DeserializeObject($json)
"rows=$($d.rows) counts=$($d.counts -join ',')"
"--- top MI (% of label entropy)"
$d.features | Sort-Object { [double]$_.mi } -Descending | Select-Object -First 15 | ForEach-Object { "{0} mi={1:N2} median-by-class={2}" -f $_.name, $_.mi, (($_.box | ForEach-Object { $_[2] }) -join ' | ') }
"--- outlier share"
$d.features | Sort-Object { [double]$_.outPct } -Descending | Select-Object -First 15 | ForEach-Object { "{0} {1:N1}% by class {2} median={3} p99={4} max={5} skew={6}" -f $_.name, $_.outPct, (($_.outClass | ForEach-Object { '{0:N1}' -f $_ }) -join '/'), $_.median, $_.p99, $_.max, $_.skew }
"--- iqr zero: $(@($d.features | Where-Object { $_.iqr -eq 0 }).Count)"
"--- key medians (Adware|Scareware|SMS|Benign) q1,med,q3"
$d.features | Where-Object { $_.name -match '^(flow_duration|total_fwd_packets|total_bwd_packets|total_fwd_packet_length|total_bwd_packet_length|packet_length_mean|flow_bytes_per_s|flow_iat_mean|init_win_bytes_fwd|init_win_bytes_bwd|source_port)$' } | ForEach-Object { "$($_.name): " + (($_.box | ForEach-Object { "$($_[1]),$($_[2]),$($_[3])" }) -join ' | ') }
"--- high corr pairs=$($d.high.Count)"; $d.high | Select-Object -First 25 | ForEach-Object { "$($_[0]) ~ $($_[1]) $($_[2])" }
"--- protocol"; $d.protocol | ForEach-Object { "$($_.value): $($_.counts -join ',')" }
"--- ports"; $d.ports | ForEach-Object { "$($_.value): $($_.counts -join ',')" }
"--- days=$($d.days.Count)"

# build the self-contained HTML report
$utf8 = New-Object Text.UTF8Encoding($false)
$tpl = [IO.File]::ReadAllText("$PSScriptRoot\eda_template.html", $utf8)
[IO.File]::WriteAllText("$dir\eda_report.html", $tpl.Replace('__DATA__', [IO.File]::ReadAllText("$dir\eda_data.json")), $utf8)
