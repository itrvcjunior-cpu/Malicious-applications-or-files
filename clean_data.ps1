# Cleans Android_Malware.csv into a new file. The source file is only read.
param(
  [string]$InPath  = "$PSScriptRoot\8 Android Malware Detection\Android_Malware.csv",
  [string]$OutPath = "$PSScriptRoot\8 Android Malware Detection\Android_Malware_clean.csv"
)
$code = @'
using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Globalization;
using System.Collections.Generic;

public static class Cleaner {
  static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
  static void Add(IDictionary<string,long> d, string k) { long v; d.TryGetValue(k, out v); d[k] = v + 1; }
  static string Fmt(IDictionary<string,long> d) { return string.Join("; ", d.Select(x => x.Key + "=" + x.Value).ToArray()); }
  class Group { public string Label; public bool Conflict; }

  public static void Run(string inPath, string outPath) {
    string[] drop = {
      // row index, identifiers, time (leakage). The index column has an empty name.
      "", "Flow ID", "Source IP", "Destination IP", "Timestamp",
      // constant
      "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags", "RST Flag Count", "CWE Flag Count", "ECE Flag Count",
      "Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate", "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate",
      // copies of other columns
      "Subflow Fwd Packets", "Subflow Fwd Bytes", "Subflow Bwd Packets", "Subflow Bwd Bytes",
      "Avg Fwd Segment Size", "Avg Bwd Segment Size", "Fwd Header Length.1", "SYN Flag Count" };

    string[] head; using (var r = new StreamReader(inPath)) head = r.ReadLine().Split(',').Select(x => x.Trim()).ToArray();
    int n = head.Length, lab = n - 1;
    var ix = new Dictionary<string,int>(); for (int i = 0; i < n; i++) ix[head[i]] = i;
    foreach (var d in drop) if (!ix.ContainsKey(d)) throw new Exception("missing column: " + d);
    var keep = Enumerable.Range(0, n).Where(i => !drop.Contains(head[i])).ToArray();
    var feats = keep.Where(i => i != lab).ToArray();

    var reasons = new SortedDictionary<string,long>(); var removedByLabel = new Dictionary<string,SortedDictionary<string,long>>();
    Action<string,string> removed = (why, label) => { Add(reasons, why); SortedDictionary<string,long> m; if (!removedByLabel.TryGetValue(why, out m)) { m = new SortedDictionary<string,long>(); removedByLabel[why] = m; } Add(m, label); };

    // returns null when the row is rejected
    Func<string[], bool, string> process = (f, count) => {
      DateTime t; string why = null;
      if (f.Length != n || f.Any(x => x.Length == 0) || f[ix["Flow ID"]].Split('-').Length != 5 ||
          !DateTime.TryParseExact(f[ix["Timestamp"]], "dd/MM/yyyy HH:mm:ss", Inv, DateTimeStyles.None, out t)) why = "1 malformed row";
      else {
        Func<string,double> V = k => double.Parse(f[ix[k]], NumberStyles.Float, Inv);
        if (V("Fwd Header Length") < 0 || V("Bwd Header Length") < 0 || V("min_seg_size_forward") < 0) why = "2 negative header length (overflow)";
        // a TCP header is at most 60 bytes
        else if (V("Fwd Header Length") > 60 * V("Total Fwd Packets") || V("Bwd Header Length") > 60 * V("Total Backward Packets") || V("min_seg_size_forward") > 60) why = "2b impossibly large header length";
        else if (V("Flow Duration") < 0|| V("Flow IAT Min") < 0) why = "3 negative time value";
        else if (V("Fwd IAT Total") > V("Flow Duration") + 1 || V("Idle Min") > V("Idle Mean") + 0.001 || V("Idle Mean") > V("Idle Max") + 0.001) why = "4 contradictory time statistics";
        else if (V("Protocol") == 0) why = "5 protocol 0";
        // a UDP header is 8 bytes, a TCP header at least 20
        else if (V("Fwd Header Length") < 8 * V("Total Fwd Packets") || V("Bwd Header Length") < 8 * V("Total Backward Packets") || V("min_seg_size_forward") < 8) why = "5b impossibly small header length";
      }
      if (why != null) { if (count) removed(why, f[f.Length - 1]); return null; }
      var sb = new StringBuilder();
      foreach (var i in feats) sb.Append(double.Parse(f[i], NumberStyles.Float, Inv).ToString("R", Inv)).Append(',');
      return sb.ToString();
    };

    // pass 1: find feature vectors that carry more than one label
    var groups = new Dictionary<string,Group>(); string line; long total = 0;
    using (var r = new StreamReader(inPath)) {
      r.ReadLine();
      while ((line = r.ReadLine()) != null) {
        total++; var f = line.Split(','); var key = process(f, true); if (key == null) continue;
        Group g; if (!groups.TryGetValue(key, out g)) groups[key] = new Group { Label = f[lab] }; else if (g.Label != f[lab]) g.Conflict = true;
      }
    }
    // pass 2: write one row per unambiguous feature vector
    var written = new HashSet<string>(); var kept = new SortedDictionary<string,long>(); long rows = 0;
    using (var r = new StreamReader(inPath))
    using (var w = new StreamWriter(new FileStream(outPath, FileMode.CreateNew), new UTF8Encoding(false))) {
      w.WriteLine(string.Join(",", keep.Select(i => head[i]).ToArray()));
      r.ReadLine();
      while ((line = r.ReadLine()) != null) {
        var f = line.Split(','); var key = process(f, false); if (key == null) continue;
        if (groups[key].Conflict) { removed("6 same features, different labels", f[lab]); continue; }
        if (!written.Add(key)) { removed("7 duplicate features", f[lab]); continue; }
        w.WriteLine(string.Join(",", keep.Select(i => f[i]).ToArray())); Add(kept, f[lab]); rows++;
      }
    }
    Console.WriteLine("input rows=" + total + " columns=" + n);
    foreach (var x in reasons) Console.WriteLine("removed " + x.Key + " : " + x.Value + "  [" + Fmt(removedByLabel[x.Key]) + "]");
    Console.WriteLine("output rows=" + rows + " columns=" + keep.Length + " removed=" + reasons.Values.Sum() + " balance=" + (total - reasons.Values.Sum() - rows));
    Console.WriteLine("output labels: " + Fmt(kept));

    // verify the written file
    using (var r = new StreamReader(outPath)) {
      var h = r.ReadLine().Split(','); int m = h.Length; string[] first = null; var varies = new bool[m];
      var eq = new bool[m,m]; for (int i = 0; i < m - 1; i++) for (int j = i + 1; j < m - 1; j++) eq[i,j] = true;
      var seen = new HashSet<string>(); long bad = 0, dup = 0, count = 0; var negCols = new SortedDictionary<string,long>(); var v = new double[m];
      while ((line = r.ReadLine()) != null) {
        count++; var f = line.Split(','); if (f.Length != m) { bad++; continue; }
        for (int i = 0; i < m - 1; i++) { if (!double.TryParse(f[i], NumberStyles.Float, Inv, out v[i]) || double.IsNaN(v[i]) || double.IsInfinity(v[i])) bad++; if (v[i] < 0) Add(negCols, h[i]); }
        if (first == null) first = f; else for (int i = 0; i < m - 1; i++) if (!varies[i] && v[i] != double.Parse(first[i], NumberStyles.Float, Inv)) varies[i] = true;
        for (int i = 0; i < m - 1; i++) for (int j = i + 1; j < m - 1; j++) if (eq[i,j] && v[i] != v[j]) eq[i,j] = false;
        if (!seen.Add(string.Join(",", v.Take(m - 1).Select(x => x.ToString("R", Inv)).ToArray()))) dup++;
      }
      Console.WriteLine("VERIFY rows=" + count + " badValues=" + bad + " duplicateFeatures=" + dup);
      Console.WriteLine("VERIFY constant: " + string.Join("; ", Enumerable.Range(0, m - 1).Where(i => !varies[i]).Select(i => h[i]).ToArray()));
      var pairs = new List<string>(); for (int i = 0; i < m - 1; i++) for (int j = i + 1; j < m - 1; j++) if (eq[i,j]) pairs.Add(h[i] + "==" + h[j]);
      Console.WriteLine("VERIFY identical: " + string.Join("; ", pairs.ToArray()));
      Console.WriteLine("VERIFY negatives: " + Fmt(negCols));
      Console.WriteLine("VERIFY columns: " + string.Join(", ", h));
    }
  }
}
'@
if (Test-Path -LiteralPath $OutPath) { throw "Output already exists: $OutPath" }
Add-Type -TypeDefinition $code -ReferencedAssemblies System.Core
[Cleaner]::Run($InPath, $OutPath)
